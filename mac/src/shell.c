/*
 * os9d - Native bash-style shell running directly on Mac OS 9
 *
 * Zero dynamic heap allocations (zero malloc/NewPtr/NewHandle):
 *   - Fixed static CWD/OLDPWD/HOME, env table (16), alias table (8).
 *   - Two static 8 KB pipe buffers for cmd1 | cmd2 and stdout streaming.
 *   - Fixed 2 KB stderr buffer and 1 KB command line buffer.
 *   - Iterative (non-recursive) directory stacks for find / rm -r.
 *   - Non-blocking integration with ToolServer via exec_submit_shell().
 *
 * Total extra static BSS: ~23 KB.
 */

#include "handlers.h"
#include "proto.h"
#include "config.h"

#include <Aliases.h>
#include <AppleEvents.h>
#include <DateTimeUtils.h>
#include <Events.h>
#include <Files.h>
#include <Gestalt.h>
#include <Memory.h>
#include <Processes.h>
#include <Script.h>
#include <string.h>

extern uint32_t gStartTick;

#define SH_MAX_LINE       1024
#define SH_MAX_PATH       256
#define SH_MAX_ARGS       32
#define SH_MAX_ENV        16
#define SH_ENV_KEY_MAX    24
#define SH_ENV_VAL_MAX    64
#define SH_MAX_ALIAS      8
#define SH_ALIAS_KEY_MAX  16
#define SH_ALIAS_VAL_MAX  64
#define SH_PIPE_CAP       8192
#define SH_ERR_CAP        2048
#define SH_MAX_CMDS       8
#define SH_MAX_STAGES     4
#define SH_MAX_DEPTH      8
#define SH_MAX_GLOB       32

typedef struct {
    Boolean used;
    char    key[SH_ENV_KEY_MAX];
    char    val[SH_ENV_VAL_MAX];
} EnvEntry;

typedef struct {
    Boolean used;
    char    name[SH_ALIAS_KEY_MAX];
    char    val[SH_ALIAS_VAL_MAX];
} AliasEntry;

typedef enum {
    SH_IDLE = 0,
    SH_NEXT_CMD,
    SH_WAIT_EXEC,
    SH_FLUSH_OUT,
    SH_FLUSH_ERR,
    SH_SEND_EOF
} ShPhase;

typedef enum {
    SEP_NONE = 0,
    SEP_SEMI,
    SEP_AND,
    SEP_OR
} CmdSep;

typedef struct {
    ShPhase  phase;
    uint16_t seq;
    uint16_t timeoutS;
    int32_t  lastStatus;
    Boolean  inPipeOut;

    char     line[SH_MAX_LINE];
    uint16_t lineLen;
    uint16_t linePos;
    CmdSep   prevSep;

    /* Active pipeline/command stdout & stderr */
    uint8_t *outBuf;
    uint32_t outLen;
    uint32_t outSent;
    uint32_t errLen;
    uint32_t errSent;

    /* Redirect target saved while waiting for async ToolServer exec */
    Boolean  execRedir;
    Boolean  execAppend;
    char     execRedirPath[SH_MAX_PATH];
} ShState;

static char       gCwd[SH_MAX_PATH];
static char       gOldCwd[SH_MAX_PATH];
static char       gHome[SH_MAX_PATH];
static EnvEntry   gEnv[SH_MAX_ENV];
static AliasEntry gAliases[SH_MAX_ALIAS];

static uint8_t    gPipeA[SH_PIPE_CAP];
static uint8_t    gPipeB[SH_PIPE_CAP];
static uint8_t    gErrBuf[SH_ERR_CAP];
static ShState    gSh;

/* ---- Small string & formatting helpers ---- */

static uint32_t slen(const char *s)
{
    uint32_t n = 0;
    while (s[n]) n++;
    return n;
}

static char to_lower_c(char c)
{
    return (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c;
}

static Boolean streq(const char *a, const char *b)
{
    while (*a && *b) {
        if (*a != *b) return false;
        a++; b++;
    }
    return (*a == *b);
}

static Boolean same_pstr_ci(ConstStr255Param a, ConstStr255Param b)
{
    uint8_t i;
    if (a[0] != b[0]) return false;
    for (i = 1; i <= a[0]; i++) {
        if (to_lower_c((char)a[i]) != to_lower_c((char)b[i])) return false;
    }
    return true;
}

static void scopy(char *dst, const char *src, uint32_t cap)
{
    uint32_t i = 0;
    if (cap == 0) return;
    while (src[i] && i < cap - 1) {
        dst[i] = src[i];
        i++;
    }
    dst[i] = '\0';
}

static void c_to_p(const char *src, Str255 dst)
{
    uint32_t i = 0;
    while (src[i] && i < 255) {
        dst[i + 1] = (unsigned char)src[i];
        i++;
    }
    dst[0] = (unsigned char)i;
}

static void p_to_c(ConstStr255Param src, char *dst, uint32_t cap)
{
    uint32_t n = src[0];
    uint32_t i;
    if (cap == 0) return;
    if (n >= cap) n = cap - 1;
    for (i = 0; i < n; i++) dst[i] = (char)src[1 + i];
    dst[n] = '\0';
}

static void buf_append(uint8_t *buf, uint32_t *len, uint32_t cap,
                       const void *data, uint32_t n)
{
    uint32_t avail;
    if (*len >= cap) return;
    avail = cap - *len;
    if (n > avail) n = avail;
    if (n > 0) {
        memcpy(buf + *len, data, n);
        *len += n;
    }
}

static void buf_puts(uint8_t *buf, uint32_t *len, uint32_t cap, const char *s)
{
    buf_append(buf, len, cap, s, slen(s));
}

static void buf_putu32(uint8_t *buf, uint32_t *len, uint32_t cap, uint32_t v)
{
    char tmp[16];
    int  i = 0;
    if (v == 0) {
        buf_append(buf, len, cap, "0", 1);
        return;
    }
    while (v > 0 && i < 14) {
        tmp[i++] = (char)('0' + (v % 10));
        v /= 10;
    }
    while (i > 0) {
        char ch = tmp[--i];
        buf_append(buf, len, cap, &ch, 1);
    }
}

static void buf_puti32(uint8_t *buf, uint32_t *len, uint32_t cap, int32_t v)
{
    if (v < 0) {
        buf_append(buf, len, cap, "-", 1);
        buf_putu32(buf, len, cap, (uint32_t)(-(int64_t)v));
    } else {
        buf_putu32(buf, len, cap, (uint32_t)v);
    }
}

static void buf_put_pad_u32(uint8_t *buf, uint32_t *len, uint32_t cap, uint32_t v, int width)
{
    char num[16];
    int  i = 0, pad;
    if (v == 0) {
        num[i++] = '0';
    } else {
        while (v > 0 && i < 14) {
            num[i++] = (char)('0' + (v % 10));
            v /= 10;
        }
    }
    pad = width - i;
    while (pad-- > 0) buf_append(buf, len, cap, " ", 1);
    while (i > 0) {
        char ch = num[--i];
        buf_append(buf, len, cap, &ch, 1);
    }
}

static void buf_put_human(uint8_t *buf, uint32_t *len, uint32_t cap, uint64_t bytes)
{
    static const char units[] = "BKMG";
    int u = 0;
    uint64_t v = bytes;
    while (v >= 1024 && u < 3) {
        v /= 1024;
        u++;
    }
    buf_putu32(buf, len, cap, (uint32_t)v);
    buf_append(buf, len, cap, &units[u], 1);
}

static void buf_put_fourcc(uint8_t *buf, uint32_t *len, uint32_t cap, OSType code)
{
    uint8_t b[4];
    int i;
    wr_u32(b, (uint32_t)code);
    for (i = 0; i < 4; i++) {
        if (b[i] < 0x20 || b[i] > 0x7E) b[i] = '?';
    }
    buf_append(buf, len, cap, b, 4);
}

static void buf_put_hex_byte(uint8_t *buf, uint32_t *len, uint32_t cap, uint8_t v)
{
    static const char hex[] = "0123456789abcdef";
    char out[2];
    out[0] = hex[(v >> 4) & 0xF];
    out[1] = hex[v & 0xF];
    buf_append(buf, len, cap, out, 2);
}

static int32_t parse_i32(const char *s, Boolean *ok)
{
    int32_t sign = 1, val = 0;
    Boolean any = false;
    if (*s == '-') { sign = -1; s++; }
    else if (*s == '+') { s++; }
    while (*s >= '0' && *s <= '9') {
        val = val * 10 + (*s - '0');
        s++;
        any = true;
    }
    if (ok) *ok = (any && *s == '\0');
    return val * sign;
}

static void err_puts(const char *s)
{
    buf_puts(gErrBuf, &gSh.errLen, SH_ERR_CAP, s);
}

static void err_oserr(const char *ctx, OSErr err)
{
    err_puts(ctx);
    err_puts(": OSErr ");
    buf_puti32(gErrBuf, &gSh.errLen, SH_ERR_CAP, (int32_t)err);
    if (err == fnfErr)       err_puts(" (not found)");
    else if (err == dupFNErr) err_puts(" (already exists)");
    else if (err == dirNFErr) err_puts(" (directory not found)");
    else if (err == fBsyErr)  err_puts(" (file busy)");
    else if (err == fLckdErr) err_puts(" (file locked)");
    else if (err == wrPermErr) err_puts(" (permission denied)");
    err_puts("\n");
}

static Boolean glob_match(const char *pat, const char *str)
{
    const char *star = NULL;
    const char *ss = NULL;

    while (*str) {
        if (*pat == '*') {
            star = pat++;
            ss = str;
        } else if (*pat == '?' || to_lower_c(*pat) == to_lower_c(*str)) {
            pat++;
            str++;
        } else if (star != NULL) {
            pat = star + 1;
            str = ++ss;
        } else {
            return false;
        }
    }
    while (*pat == '*') pat++;
    return (*pat == '\0');
}

static Boolean has_glob(const char *s)
{
    while (*s) {
        if (*s == '*' || *s == '?') return true;
        s++;
    }
    return false;
}

/* ---- Env & alias tables ---- */

static const char *env_get(const char *key)
{
    int i;
    if (streq(key, "PWD"))    return gCwd;
    if (streq(key, "OLDPWD")) return gOldCwd;
    if (streq(key, "HOME"))   return gHome;
    for (i = 0; i < SH_MAX_ENV; i++) {
        if (gEnv[i].used && streq(gEnv[i].key, key)) {
            return gEnv[i].val;
        }
    }
    return NULL;
}

static void env_set(const char *key, const char *val)
{
    int i, empty = -1;
    if (streq(key, "HOME")) {
        scopy(gHome, val, SH_MAX_PATH);
        return;
    }
    for (i = 0; i < SH_MAX_ENV; i++) {
        if (gEnv[i].used && streq(gEnv[i].key, key)) {
            scopy(gEnv[i].val, val, SH_ENV_VAL_MAX);
            return;
        }
        if (!gEnv[i].used && empty < 0) empty = i;
    }
    if (empty >= 0) {
        gEnv[empty].used = true;
        scopy(gEnv[empty].key, key, SH_ENV_KEY_MAX);
        scopy(gEnv[empty].val, val, SH_ENV_VAL_MAX);
    }
}

static void env_unset(const char *key)
{
    int i;
    for (i = 0; i < SH_MAX_ENV; i++) {
        if (gEnv[i].used && streq(gEnv[i].key, key)) {
            gEnv[i].used = false;
            return;
        }
    }
}

static const char *alias_get(const char *name)
{
    int i;
    for (i = 0; i < SH_MAX_ALIAS; i++) {
        if (gAliases[i].used && streq(gAliases[i].name, name)) {
            return gAliases[i].val;
        }
    }
    return NULL;
}

static void alias_set(const char *name, const char *val)
{
    int i, empty = -1;
    for (i = 0; i < SH_MAX_ALIAS; i++) {
        if (gAliases[i].used && streq(gAliases[i].name, name)) {
            scopy(gAliases[i].val, val, SH_ALIAS_VAL_MAX);
            return;
        }
        if (!gAliases[i].used && empty < 0) empty = i;
    }
    if (empty >= 0) {
        gAliases[empty].used = true;
        scopy(gAliases[empty].name, name, SH_ALIAS_KEY_MAX);
        scopy(gAliases[empty].val, val, SH_ALIAS_VAL_MAX);
    }
}

static void alias_unset(const char *name)
{
    int i;
    for (i = 0; i < SH_MAX_ALIAS; i++) {
        if (gAliases[i].used && streq(gAliases[i].name, name)) {
            gAliases[i].used = false;
            return;
        }
    }
}

/* ---- HFS path resolution ---- */

static Boolean is_mounted_volume(const char *prefix, uint32_t plen)
{
    HParamBlockRec hpb;
    Str63          vname;
    short          idx = 1;
    char           vc[64];

    for (;;) {
        OSErr err;
        memset(&hpb, 0, sizeof(hpb));
        vname[0] = 0;
        hpb.volumeParam.ioNamePtr  = vname;
        hpb.volumeParam.ioVolIndex = idx++;
        err = PBHGetVInfoSync(&hpb);
        if (err != noErr) return false;
        p_to_c(vname, vc, sizeof(vc));
        if (slen(vc) == plen) {
            uint32_t i;
            Boolean match = true;
            for (i = 0; i < plen; i++) {
                if (to_lower_c(vc[i]) != to_lower_c(prefix[i])) {
                    match = false;
                    break;
                }
            }
            if (match) return true;
        }
    }
}

static void ensure_trailing_colon(char *path, uint32_t cap)
{
    uint32_t n = slen(path);
    if (n > 0 && path[n - 1] != ':' && n + 1 < cap) {
        path[n] = ':';
        path[n + 1] = '\0';
    }
}

static void path_parent(char *path)
{
    uint32_t n = slen(path);
    uint32_t firstColon = 0;
    uint32_t i;

    if (n == 0) return;
    while (firstColon < n && path[firstColon] != ':') firstColon++;
    if (firstColon >= n) return;
    /* Trim trailing colon if not volume root */
    if (path[n - 1] == ':' && n - 1 > firstColon) {
        n--;
        path[n] = '\0';
    }
    if (n - 1 == firstColon) {
        return; /* already at volume root */
    }
    i = n;
    while (i > firstColon && path[i - 1] != ':') i--;
    path[i] = '\0';
}

static void path_join_part(char *dst, uint32_t cap, const char *part)
{
    uint32_t n;
    if (part[0] == '\0' || streq(part, ".")) return;
    if (streq(part, "..")) {
        path_parent(dst);
        return;
    }
    ensure_trailing_colon(dst, cap);
    n = slen(dst);
    scopy(dst + n, part, cap - n);
}

static void resolve_path(const char *in, char *out, uint32_t cap)
{
    const char *p = in;
    const char *colon;
    char        part[64];

    if (in == NULL || in[0] == '\0' || streq(in, ".")) {
        scopy(out, gCwd, cap);
        return;
    }
    if (streq(in, "~")) {
        scopy(out, gHome, cap);
        return;
    }
    if (in[0] == '~' && (in[1] == ':' || in[1] == '/')) {
        scopy(out, gHome, cap);
        p = in + 2;
    } else if (streq(in, "/")) {
        scopy(out, gHome, cap);
        return;
    } else if (in[0] == ':') {
        scopy(out, gCwd, cap);
        p = in + 1;
    } else {
        /* If prefix before first ':' matches a mounted volume -> absolute path */
        colon = in;
        while (*colon && *colon != ':') colon++;
        if (*colon == ':' && colon > in && is_mounted_volume(in, (uint32_t)(colon - in))) {
            uint32_t vlen = (uint32_t)(colon - in) + 1;
            if (vlen >= cap) vlen = cap - 1;
            memcpy(out, in, vlen);
            out[vlen] = '\0';
            p = colon + 1;
        } else {
            scopy(out, gCwd, cap);
        }
    }

    while (*p) {
        uint32_t i = 0;
        /* Accept both HFS ':' and convenience '/' for '..' / nested relative segments */
        while (*p && *p != ':' && *p != '/') {
            if (i < sizeof(part) - 1) part[i++] = *p;
            p++;
        }
        part[i] = '\0';
        path_join_part(out, cap, part);
        if (*p == ':' || *p == '/') p++;
    }
}

static OSErr stat_path(const char *path, FSSpec *outSpec, CInfoPBRec *outPB, Boolean *isDir)
{
    Str255 pp;
    OSErr  err;

    c_to_p(path, pp);
    err = FSMakeFSSpec(0, 0, pp, outSpec);
    if (err != noErr) return err;
    memset(outPB, 0, sizeof(*outPB));
    outPB->hFileInfo.ioNamePtr   = outSpec->name;
    outPB->hFileInfo.ioVRefNum   = outSpec->vRefNum;
    outPB->hFileInfo.ioDirID     = outSpec->parID;
    outPB->hFileInfo.ioFDirIndex = 0;
    err = PBGetCatInfoSync(outPB);
    if (err == noErr && isDir) {
        *isDir = (outPB->hFileInfo.ioFlAttrib & ioDirMask) != 0;
    }
    return err;
}

static Boolean write_file_bytes(const char *path, const uint8_t *data,
                                uint32_t len, Boolean append)
{
    Str255 pp;
    FSSpec spec;
    short  refNum;
    OSErr  err;
    long   cnt = (long)len;

    c_to_p(path, pp);
    err = FSMakeFSSpec(0, 0, pp, &spec);
    if (err == fnfErr) {
        err = FSpCreate(&spec, 'ttxt', 'TEXT', smSystemScript);
        if (err != noErr) {
            err_oserr(path, err);
            return false;
        }
    } else if (err != noErr) {
        err_oserr(path, err);
        return false;
    }
    err = FSpOpenDF(&spec, fsWrPerm, &refNum);
    if (err != noErr) {
        err_oserr(path, err);
        return false;
    }
    if (append) {
        (void)SetFPos(refNum, fsFromLEOF, 0);
    } else {
        (void)SetEOF(refNum, (long)len);
        (void)SetFPos(refNum, fsFromStart, 0);
    }
    if (len > 0) {
        err = FSWrite(refNum, &cnt, data);
    }
    (void)FSClose(refNum);
    if (err != noErr) {
        err_oserr(path, err);
        return false;
    }
    return true;
}

static Boolean read_file_into(const char *path, Boolean rsrc,
                              uint8_t *dst, uint32_t cap, uint32_t *outLen)
{
    Str255 pp;
    FSSpec spec;
    short  refNum;
    OSErr  err;
    long   cnt = (long)cap;

    *outLen = 0;
    c_to_p(path, pp);
    err = FSMakeFSSpec(0, 0, pp, &spec);
    if (err != noErr) {
        err_oserr(path, err);
        return false;
    }
    err = rsrc ? FSpOpenRF(&spec, fsRdPerm, &refNum) : FSpOpenDF(&spec, fsRdPerm, &refNum);
    if (err != noErr) {
        err_oserr(path, err);
        return false;
    }
    err = FSRead(refNum, &cnt, dst);
    (void)FSClose(refNum);
    if (err != noErr && err != eofErr) {
        err_oserr(path, err);
        return false;
    }
    if (cnt > 0) *outLen = (uint32_t)cnt;
    return true;
}

/* Normalize Mac CR and CRLF line endings to LF in place (or copy to out) */
static void append_normalized(uint8_t *out, uint32_t *outLen, uint32_t cap,
                              const uint8_t *in, uint32_t inLen)
{
    uint32_t i;
    for (i = 0; i < inLen && *outLen < cap; i++) {
        uint8_t c = in[i];
        if (c == '\r') {
            out[(*outLen)++] = '\n';
            if (i + 1 < inLen && in[i + 1] == '\n') i++;
        } else {
            out[(*outLen)++] = c;
        }
    }
}

/* ---- Directory glob expansion ---- */

static int expand_glob(const char *arg, char results[][SH_MAX_PATH], int maxOut)
{
    char       full[SH_MAX_PATH];
    char       dir[SH_MAX_PATH];
    const char *pat;
    uint32_t   n, lastSep = 0, i;
    Boolean    foundSep = false;
    FSSpec     spec;
    CInfoPBRec pb;
    Boolean    isDir = false;
    short      idx = 1;
    int        count = 0;

    if (maxOut <= 0) return 0;
    if (!has_glob(arg)) {
        scopy(results[0], arg, SH_MAX_PATH);
        return 1;
    }

    resolve_path(arg, full, sizeof(full));
    n = slen(full);
    for (i = 0; i < n; i++) {
        if (full[i] == ':') {
            lastSep = i;
            foundSep = true;
        }
    }
    if (!foundSep || lastSep + 1 >= n) {
        scopy(results[0], arg, SH_MAX_PATH);
        return 1;
    }
    memcpy(dir, full, lastSep + 1);
    dir[lastSep + 1] = '\0';
    pat = full + lastSep + 1;

    if (stat_path(dir, &spec, &pb, &isDir) != noErr || !isDir) {
        return 0;
    }

    while (count < maxOut) {
        CInfoPBRec cpb;
        Str63      name;
        char       nc[64];
        memset(&cpb, 0, sizeof(cpb));
        name[0] = 0;
        cpb.hFileInfo.ioNamePtr   = name;
        cpb.hFileInfo.ioVRefNum   = spec.vRefNum;
        cpb.hFileInfo.ioDirID     = pb.dirInfo.ioDrDirID;
        cpb.hFileInfo.ioFDirIndex = idx++;
        if (PBGetCatInfoSync(&cpb) != noErr) break;
        p_to_c(name, nc, sizeof(nc));
        if (glob_match(pat, nc)) {
            scopy(results[count], dir, SH_MAX_PATH);
            scopy(results[count] + slen(results[count]), nc,
                  SH_MAX_PATH - slen(results[count]));
            count++;
        }
    }
    return count;
}

/* ---- Built-in command list (used by help and OP_SHELL_COMPLETE) ---- */

static const char *kBuiltins[] = {
    "alias", "cat", "cd", "chmod", "clear", "cp", "date", "df", "echo",
    "env", "exec", "exit", "export", "false", "find", "free",
    "grep", "head", "help", "hexdump", "info", "launch", "ll", "ls",
    "mkdir", "mpw", "mv", "open", "ps", "pwd", "quit", "reboot", "rm", "select",
    "settype", "shutdown", "stat", "tail", "touch", "true", "unalias",
    "uname", "unset", "uptime", "wc", NULL
};

/* ---- Native built-in command implementations ---- */

static int32_t cmd_ls(int argc, char **argv, uint8_t *out, uint32_t *outLen, uint32_t cap)
{
    Boolean longFmt = false;
    int     i, start = 1;

    while (start < argc && argv[start][0] == '-' && argv[start][1] != '\0') {
        const char *f = argv[start] + 1;
        while (*f) {
            if (*f == 'l') longFmt = true;
            f++;
        }
        start++;
    }
    if (streq(argv[0], "ll")) longFmt = true;

    if (start >= argc) {
        static char *dotArgs[2];
        dotArgs[0] = argv[0];
        dotArgs[1] = ".";
        argv = dotArgs;
        argc = 2;
        start = 1;
    }

    for (i = start; i < argc; i++) {
        char       full[SH_MAX_PATH];
        FSSpec     spec;
        CInfoPBRec pb;
        Boolean    isDir = false;
        short      idx = 1;
        OSErr      err;

        if (streq(argv[i], "/vols") || streq(argv[i], "volumes")) {
            HParamBlockRec hpb;
            Str63          vname;
            char           vc[64];
            for (;;) {
                memset(&hpb, 0, sizeof(hpb));
                vname[0] = 0;
                hpb.volumeParam.ioNamePtr  = vname;
                hpb.volumeParam.ioVolIndex = idx++;
                if (PBHGetVInfoSync(&hpb) != noErr) break;
                p_to_c(vname, vc, sizeof(vc));
                buf_puts(out, outLen, cap, vc);
                buf_puts(out, outLen, cap, ":\n");
            }
            continue;
        }

        resolve_path(argv[i], full, sizeof(full));
        err = stat_path(full, &spec, &pb, &isDir);
        if (err != noErr) {
            err_oserr(argv[i], err);
            return (int32_t)err;
        }
        if (!isDir) {
            char nc[64];
            p_to_c(spec.name, nc, sizeof(nc));
            if (longFmt) {
                buf_puts(out, outLen, cap, (pb.hFileInfo.ioFlAttrib & 0x01) ? "-r " : "-w ");
                buf_put_pad_u32(out, outLen, cap, (uint32_t)pb.hFileInfo.ioFlLgLen, 9);
                buf_puts(out, outLen, cap, " ");
                buf_put_pad_u32(out, outLen, cap, (uint32_t)pb.hFileInfo.ioFlRLgLen, 7);
                buf_puts(out, outLen, cap, " ");
                buf_put_fourcc(out, outLen, cap, pb.hFileInfo.ioFlFndrInfo.fdType);
                buf_puts(out, outLen, cap, "/");
                buf_put_fourcc(out, outLen, cap, pb.hFileInfo.ioFlFndrInfo.fdCreator);
                buf_puts(out, outLen, cap, " ");
            }
            buf_puts(out, outLen, cap, nc);
            buf_puts(out, outLen, cap, "\n");
            continue;
        }

        if (argc - start > 1) {
            buf_puts(out, outLen, cap, full);
            buf_puts(out, outLen, cap, "\n");
        }
        for (;;) {
            CInfoPBRec cpb;
            Str63      name;
            char       nc[64];
            Boolean    eDir;

            memset(&cpb, 0, sizeof(cpb));
            name[0] = 0;
            cpb.hFileInfo.ioNamePtr   = name;
            cpb.hFileInfo.ioVRefNum   = spec.vRefNum;
            cpb.hFileInfo.ioDirID     = pb.dirInfo.ioDrDirID;
            cpb.hFileInfo.ioFDirIndex = idx++;
            err = PBGetCatInfoSync(&cpb);
            if (err == fnfErr) break;
            if (err != noErr) {
                err_oserr(full, err);
                return (int32_t)err;
            }
            p_to_c(name, nc, sizeof(nc));
            eDir = (cpb.hFileInfo.ioFlAttrib & ioDirMask) != 0;
            if (longFmt) {
                if (eDir) {
                    buf_puts(out, outLen, cap, "d-         -       - fold/MACS ");
                } else {
                    buf_puts(out, outLen, cap, (cpb.hFileInfo.ioFlAttrib & 0x01) ? "-r " : "-w ");
                    buf_put_pad_u32(out, outLen, cap, (uint32_t)cpb.hFileInfo.ioFlLgLen, 9);
                    buf_puts(out, outLen, cap, " ");
                    buf_put_pad_u32(out, outLen, cap, (uint32_t)cpb.hFileInfo.ioFlRLgLen, 7);
                    buf_puts(out, outLen, cap, " ");
                    buf_put_fourcc(out, outLen, cap, cpb.hFileInfo.ioFlFndrInfo.fdType);
                    buf_puts(out, outLen, cap, "/");
                    buf_put_fourcc(out, outLen, cap, cpb.hFileInfo.ioFlFndrInfo.fdCreator);
                    buf_puts(out, outLen, cap, " ");
                }
            }
            buf_puts(out, outLen, cap, nc);
            if (eDir) buf_puts(out, outLen, cap, ":");
            buf_puts(out, outLen, cap, "\n");
        }
    }
    return 0;
}

static int32_t cmd_cd(int argc, char **argv)
{
    char       target[SH_MAX_PATH];
    FSSpec     spec;
    CInfoPBRec pb;
    Boolean    isDir = false;
    OSErr      err;

    if (argc < 2) {
        scopy(target, gHome, sizeof(target));
    } else if (streq(argv[1], "-")) {
        scopy(target, gOldCwd, sizeof(target));
    } else {
        resolve_path(argv[1], target, sizeof(target));
    }
    ensure_trailing_colon(target, sizeof(target));

    err = stat_path(target, &spec, &pb, &isDir);
    if (err != noErr) {
        err_oserr(target, err);
        return (int32_t)err;
    }
    if (!isDir) {
        err_puts(target);
        err_puts(": not a directory\n");
        return 1;
    }
    scopy(gOldCwd, gCwd, sizeof(gOldCwd));
    scopy(gCwd, target, sizeof(gCwd));
    return 0;
}

static int32_t cmd_stat(int argc, char **argv, uint8_t *out, uint32_t *outLen, uint32_t cap)
{
    char       full[SH_MAX_PATH];
    FSSpec     spec;
    CInfoPBRec pb;
    Boolean    isDir = false;
    OSErr      err;

    if (argc < 2) { err_puts("usage: stat <path>\n"); return 1; }
    resolve_path(argv[1], full, sizeof(full));
    err = stat_path(full, &spec, &pb, &isDir);
    if (err != noErr) { err_oserr(argv[1], err); return (int32_t)err; }

    buf_puts(out, outLen, cap, "path: "); buf_puts(out, outLen, cap, full); buf_puts(out, outLen, cap, "\n");
    buf_puts(out, outLen, cap, "kind: "); buf_puts(out, outLen, cap, isDir ? "dir" : "file");
    if (!isDir && (pb.hFileInfo.ioFlAttrib & 0x01)) buf_puts(out, outLen, cap, " (locked)");
    buf_puts(out, outLen, cap, "\n");
    if (!isDir) {
        buf_puts(out, outLen, cap, "type: ");
        buf_put_fourcc(out, outLen, cap, pb.hFileInfo.ioFlFndrInfo.fdType);
        buf_puts(out, outLen, cap, "/");
        buf_put_fourcc(out, outLen, cap, pb.hFileInfo.ioFlFndrInfo.fdCreator);
        buf_puts(out, outLen, cap, "\ndata: ");
        buf_putu32(out, outLen, cap, (uint32_t)pb.hFileInfo.ioFlLgLen);
        buf_puts(out, outLen, cap, " bytes\nrsrc: ");
        buf_putu32(out, outLen, cap, (uint32_t)pb.hFileInfo.ioFlRLgLen);
        buf_puts(out, outLen, cap, " bytes\n");
    }
    return 0;
}

static int32_t cmd_df(uint8_t *out, uint32_t *outLen, uint32_t cap)
{
    short idx = 1;
    Str63 vname;
    char  vc[64];

    buf_puts(out, outLen, cap, "VOLUME            TOTAL    FREE\n");
    for (;;) {
        XVolumeParam xpb;
        uint64_t     total = 0, freeB = 0;
        OSErr        err;

        memset(&xpb, 0, sizeof(xpb));
        vname[0] = 0;
        xpb.ioNamePtr  = vname;
        xpb.ioVolIndex = idx++;
        err = PBXGetVolInfoSync(&xpb);
        if (err == nsvErr) break;
        if (err == noErr) {
            memcpy(&total, &xpb.ioVTotalBytes, 8);
            memcpy(&freeB, &xpb.ioVFreeBytes,  8);
        } else {
            HParamBlockRec hpb;
            memset(&hpb, 0, sizeof(hpb));
            vname[0] = 0;
            hpb.volumeParam.ioNamePtr  = vname;
            hpb.volumeParam.ioVolIndex = (short)(idx - 1);
            if (PBHGetVInfoSync(&hpb) != noErr) break;
            total = (uint64_t)(uint32_t)hpb.volumeParam.ioVNmAlBlks *
                    (uint64_t)(uint32_t)hpb.volumeParam.ioVAlBlkSiz;
            freeB = (uint64_t)(uint32_t)hpb.volumeParam.ioVFrBlk *
                    (uint64_t)(uint32_t)hpb.volumeParam.ioVAlBlkSiz;
        }
        p_to_c(vname, vc, sizeof(vc));
        buf_puts(out, outLen, cap, vc);
        {
            int pad = 18 - (int)slen(vc);
            while (pad-- > 0) buf_append(out, outLen, cap, " ", 1);
        }
        buf_put_human(out, outLen, cap, total);
        buf_puts(out, outLen, cap, "    ");
        buf_put_human(out, outLen, cap, freeB);
        buf_puts(out, outLen, cap, "\n");
    }
    return 0;
}

static int32_t cmd_cat(int argc, char **argv, const uint8_t *in, uint32_t inLen,
                       uint8_t *out, uint32_t *outLen, uint32_t cap)
{
    Boolean rsrc = false;
    int     i, start = 1;
    uint8_t *scratch = tx_payload_buf();

    while (start < argc && streq(argv[start], "-rsrc")) {
        rsrc = true;
        start++;
    }
    if (start >= argc) {
        append_normalized(out, outLen, cap, in, inLen);
        return 0;
    }
    for (i = start; i < argc; i++) {
        char     full[SH_MAX_PATH];
        uint32_t got = 0;
        resolve_path(argv[i], full, sizeof(full));
        if (!read_file_into(full, rsrc, scratch, SH_PIPE_CAP, &got)) {
            return 1;
        }
        append_normalized(out, outLen, cap, scratch, got);
    }
    return 0;
}

static int32_t cmd_head_tail(Boolean isTail, int argc, char **argv,
                             const uint8_t *in, uint32_t inLen,
                             uint8_t *out, uint32_t *outLen, uint32_t cap)
{
    int32_t  n = 10;
    int      argIdx = 1;
    const uint8_t *src = in;
    uint32_t srcLen = inLen;
    uint8_t *scratch = tx_payload_buf();
    uint32_t lines = 0, i;

    if (argIdx < argc && streq(argv[argIdx], "-n") && argIdx + 1 < argc) {
        Boolean ok = false;
        n = parse_i32(argv[argIdx + 1], &ok);
        if (!ok || n < 0) n = 10;
        argIdx += 2;
    } else if (argIdx < argc && argv[argIdx][0] == '-' && argv[argIdx][1] >= '0' && argv[argIdx][1] <= '9') {
        n = parse_i32(argv[argIdx] + 1, NULL);
        argIdx++;
    }

    if (argIdx < argc) {
        char full[SH_MAX_PATH];
        uint32_t got = 0;
        resolve_path(argv[argIdx], full, sizeof(full));
        if (!read_file_into(full, false, scratch, SH_PIPE_CAP, &got)) return 1;
        src = scratch;
        srcLen = got;
    }

    if (!isTail) {
        for (i = 0; i < srcLen && (int32_t)lines < n && *outLen < cap; i++) {
            uint8_t c = src[i];
            if (c == '\r') {
                out[(*outLen)++] = '\n';
                if (i + 1 < srcLen && src[i + 1] == '\n') i++;
                lines++;
            } else {
                out[(*outLen)++] = c;
                if (c == '\n') lines++;
            }
        }
        return 0;
    }

    /* tail: count line endings backwards */
    {
        int32_t  need = n;
        uint32_t endPos = srcLen;
        uint32_t scanPos;
        if (endPos > 0 && (src[endPos - 1] == '\n' || src[endPos - 1] == '\r')) {
            endPos--;
        }
        scanPos = endPos;
        while (scanPos > 0 && need > 0) {
            uint8_t c;
            scanPos--;
            c = src[scanPos];
            if (c == '\n' || c == '\r') {
                need--;
                if (need == 0) {
                    scanPos++;
                    break;
                }
            }
        }
        append_normalized(out, outLen, cap, src + scanPos,
                          (uint32_t)((scanPos <= srcLen) ? (srcLen - scanPos) : 0));
    }
    return 0;
}

static int32_t cmd_wc(int argc, char **argv, const uint8_t *in, uint32_t inLen,
                      uint8_t *out, uint32_t *outLen, uint32_t cap)
{
    Boolean onlyL = false, onlyW = false, onlyC = false;
    int     argIdx = 1;
    const uint8_t *src = in;
    uint32_t srcLen = inLen;
    uint8_t *scratch = tx_payload_buf();
    uint32_t l = 0, w = 0, i;
    Boolean inWord = false;

    while (argIdx < argc && argv[argIdx][0] == '-') {
        const char *f = argv[argIdx] + 1;
        while (*f) {
            if (*f == 'l') onlyL = true;
            else if (*f == 'w') onlyW = true;
            else if (*f == 'c') onlyC = true;
            f++;
        }
        argIdx++;
    }
    if (argIdx < argc) {
        char full[SH_MAX_PATH];
        uint32_t got = 0;
        resolve_path(argv[argIdx], full, sizeof(full));
        if (!read_file_into(full, false, scratch, SH_PIPE_CAP, &got)) return 1;
        src = scratch;
        srcLen = got;
    }

    for (i = 0; i < srcLen; i++) {
        uint8_t c = src[i];
        if (c == '\r') {
            l++;
            if (i + 1 < srcLen && src[i + 1] == '\n') i++;
            inWord = false;
        } else if (c == '\n') {
            l++;
            inWord = false;
        } else if (c == ' ' || c == '\t') {
            inWord = false;
        } else if (!inWord) {
            inWord = true;
            w++;
        }
    }

    if (onlyL) {
        buf_putu32(out, outLen, cap, l);
    } else if (onlyW) {
        buf_putu32(out, outLen, cap, w);
    } else if (onlyC) {
        buf_putu32(out, outLen, cap, srcLen);
    } else {
        buf_put_pad_u32(out, outLen, cap, l, 6);
        buf_puts(out, outLen, cap, " ");
        buf_put_pad_u32(out, outLen, cap, w, 6);
        buf_puts(out, outLen, cap, " ");
        buf_put_pad_u32(out, outLen, cap, srcLen, 8);
    }
    buf_puts(out, outLen, cap, "\n");
    return 0;
}

static Boolean contains_sub(const char *hay, uint32_t hlen, const char *needle,
                            uint32_t nlen, Boolean ci)
{
    uint32_t i, j;
    if (nlen == 0) return true;
    if (nlen > hlen) return false;
    for (i = 0; i <= hlen - nlen; i++) {
        Boolean match = true;
        for (j = 0; j < nlen; j++) {
            char a = hay[i + j], b = needle[j];
            if (ci) { a = to_lower_c(a); b = to_lower_c(b); }
            if (a != b) { match = false; break; }
        }
        if (match) return true;
    }
    return false;
}

static int32_t cmd_grep(int argc, char **argv, const uint8_t *in, uint32_t inLen,
                        uint8_t *out, uint32_t *outLen, uint32_t cap)
{
    Boolean ci = false, inv = false, num = false;
    int     i = 1;
    const char *pat;
    uint32_t patLen;
    const uint8_t *src = in;
    uint32_t srcLen = inLen;
    uint8_t *scratch = tx_payload_buf();
    uint32_t pos = 0, lineNo = 0;
    Boolean matched = false;

    while (i < argc && argv[i][0] == '-' && argv[i][1] != '\0') {
        const char *f = argv[i] + 1;
        while (*f) {
            if (*f == 'i') ci = true;
            else if (*f == 'v') inv = true;
            else if (*f == 'n') num = true;
            f++;
        }
        i++;
    }
    if (i >= argc) {
        err_puts("usage: grep [-ivn] <pattern> [file]\n");
        return 2;
    }
    pat = argv[i++];
    patLen = slen(pat);

    if (i < argc) {
        char full[SH_MAX_PATH];
        uint32_t got = 0;
        resolve_path(argv[i], full, sizeof(full));
        if (!read_file_into(full, false, scratch, SH_PIPE_CAP, &got)) return 2;
        src = scratch;
        srcLen = got;
    }

    while (pos < srcLen) {
        uint32_t start = pos, end;
        Boolean hit;
        while (pos < srcLen && src[pos] != '\n' && src[pos] != '\r') pos++;
        end = pos;
        if (pos < srcLen) {
            if (src[pos] == '\r' && pos + 1 < srcLen && src[pos + 1] == '\n') pos += 2;
            else pos++;
        }
        lineNo++;
        hit = contains_sub((const char *)(src + start), end - start, pat, patLen, ci);
        if (inv) hit = !hit;
        if (hit) {
            matched = true;
            if (num) {
                buf_putu32(out, outLen, cap, lineNo);
                buf_puts(out, outLen, cap, ":");
            }
            buf_append(out, outLen, cap, src + start, end - start);
            buf_puts(out, outLen, cap, "\n");
        }
    }
    return matched ? 0 : 1;
}

static int32_t cmd_hexdump(int argc, char **argv, const uint8_t *in, uint32_t inLen,
                           uint8_t *out, uint32_t *outLen, uint32_t cap)
{
    int32_t maxBytes = 256;
    int     i = 1;
    const uint8_t *src = in;
    uint32_t srcLen = inLen;
    uint8_t *scratch = tx_payload_buf();
    uint32_t off;

    if (i < argc && streq(argv[i], "-n") && i + 1 < argc) {
        maxBytes = parse_i32(argv[i + 1], NULL);
        if (maxBytes <= 0) maxBytes = 256;
        i += 2;
    }
    if (i < argc) {
        char full[SH_MAX_PATH];
        uint32_t got = 0;
        resolve_path(argv[i], full, sizeof(full));
        if (!read_file_into(full, false, scratch, (uint32_t)(maxBytes > SH_PIPE_CAP ? SH_PIPE_CAP : maxBytes), &got)) {
            return 1;
        }
        src = scratch;
        srcLen = got;
    }
    if ((uint32_t)maxBytes < srcLen) srcLen = (uint32_t)maxBytes;

    for (off = 0; off < srcLen && *outLen + 64 < cap; off += 16) {
        uint32_t j;
        buf_put_hex_byte(out, outLen, cap, (uint8_t)(off >> 8));
        buf_put_hex_byte(out, outLen, cap, (uint8_t)(off & 0xFF));
        buf_puts(out, outLen, cap, ": ");
        for (j = 0; j < 16; j++) {
            if (off + j < srcLen) {
                buf_put_hex_byte(out, outLen, cap, src[off + j]);
                buf_puts(out, outLen, cap, " ");
            } else {
                buf_puts(out, outLen, cap, "   ");
            }
        }
        buf_puts(out, outLen, cap, " ");
        for (j = 0; j < 16 && off + j < srcLen; j++) {
            uint8_t c = src[off + j];
            if (c < 0x20 || c > 0x7E) c = '.';
            buf_append(out, outLen, cap, &c, 1);
        }
        buf_puts(out, outLen, cap, "\n");
    }
    return 0;
}

static int32_t cmd_mkdir(int argc, char **argv)
{
    Boolean parents = false;
    int     i = 1;

    while (i < argc && streq(argv[i], "-p")) {
        parents = true;
        i++;
    }
    if (i >= argc) { err_puts("usage: mkdir [-p] <path...>\n"); return 1; }

    for (; i < argc; i++) {
        char   full[SH_MAX_PATH];
        FSSpec spec;
        long   did = 0;
        OSErr  err;

        resolve_path(argv[i], full, sizeof(full));
        if (parents) {
            char     tmp[SH_MAX_PATH];
            uint32_t n = slen(full);
            uint32_t p = 0;
            while (p < n && full[p] != ':') p++;
            if (p < n) p++;
            while (p < n) {
                uint32_t q = p;
                Str255   pp;
                while (q < n && full[q] != ':') q++;
                memcpy(tmp, full, q);
                tmp[q] = '\0';
                c_to_p(tmp, pp);
                err = FSMakeFSSpec(0, 0, pp, &spec);
                if (err == fnfErr) {
                    err = FSpDirCreate(&spec, smSystemScript, &did);
                    if (err != noErr && err != dupFNErr) {
                        err_oserr(tmp, err);
                        return (int32_t)err;
                    }
                }
                p = (q < n) ? q + 1 : q;
            }
        } else {
            Str255 pp;
            c_to_p(full, pp);
            err = FSMakeFSSpec(0, 0, pp, &spec);
            if (err != noErr && err != fnfErr) {
                err_oserr(argv[i], err);
                return (int32_t)err;
            }
            err = FSpDirCreate(&spec, smSystemScript, &did);
            if (err != noErr) {
                err_oserr(argv[i], err);
                return (int32_t)err;
            }
        }
    }
    return 0;
}

typedef struct {
    short vRefNum;
    long  dirID;
    short index;
    char  path[SH_MAX_PATH];
} DirFrame;

static int32_t rm_recursive(const char *rootPath)
{
    DirFrame   stack[SH_MAX_DEPTH];
    int        sp = 0;
    FSSpec     spec;
    CInfoPBRec pb;
    Boolean    isDir = false;
    OSErr      err;

    err = stat_path(rootPath, &spec, &pb, &isDir);
    if (err != noErr) return (int32_t)err;
    if (!isDir) {
        return (int32_t)FSpDelete(&spec);
    }

    stack[0].vRefNum = spec.vRefNum;
    stack[0].dirID   = pb.dirInfo.ioDrDirID;
    stack[0].index   = 1;
    scopy(stack[0].path, rootPath, SH_MAX_PATH);
    ensure_trailing_colon(stack[0].path, SH_MAX_PATH);

    while (sp >= 0) {
        CInfoPBRec cpb;
        Str63      name;
        char       nc[64];
        char       child[SH_MAX_PATH];
        Boolean    eDir;

        memset(&cpb, 0, sizeof(cpb));
        name[0] = 0;
        cpb.hFileInfo.ioNamePtr   = name;
        cpb.hFileInfo.ioVRefNum   = stack[sp].vRefNum;
        cpb.hFileInfo.ioDirID     = stack[sp].dirID;
        cpb.hFileInfo.ioFDirIndex = stack[sp].index;
        err = PBGetCatInfoSync(&cpb);
        if (err == fnfErr) {
            Str255 pp;
            FSSpec dspec;
            char   dpath[SH_MAX_PATH];
            scopy(dpath, stack[sp].path, sizeof(dpath));
            if (slen(dpath) > 0 && dpath[slen(dpath) - 1] == ':') {
                dpath[slen(dpath) - 1] = '\0';
            }
            c_to_p(dpath, pp);
            if (FSMakeFSSpec(0, 0, pp, &dspec) == noErr) {
                err = FSpDelete(&dspec);
                if (err != noErr) return (int32_t)err;
            }
            sp--;
            continue;
        }
        if (err != noErr) return (int32_t)err;

        p_to_c(name, nc, sizeof(nc));
        scopy(child, stack[sp].path, sizeof(child));
        scopy(child + slen(child), nc, sizeof(child) - slen(child));
        eDir = (cpb.hFileInfo.ioFlAttrib & ioDirMask) != 0;
        if (eDir) {
            if (sp + 1 >= SH_MAX_DEPTH) {
                err_puts("rm: max directory depth exceeded\n");
                return 1;
            }
            sp++;
            stack[sp].vRefNum = stack[sp - 1].vRefNum;
            stack[sp].dirID   = cpb.dirInfo.ioDrDirID;
            stack[sp].index   = 1;
            scopy(stack[sp].path, child, SH_MAX_PATH);
            ensure_trailing_colon(stack[sp].path, SH_MAX_PATH);
        } else {
            Str255 pp;
            FSSpec fspec;
            c_to_p(child, pp);
            if (FSMakeFSSpec(0, 0, pp, &fspec) == noErr) {
                err = FSpDelete(&fspec);
                if (err != noErr) return (int32_t)err;
            }
            /* Note: do not advance index after deleting entry #index */
        }
    }
    return 0;
}

static int32_t cmd_rm(int argc, char **argv)
{
    Boolean rec = false, force = false;
    int     i = 1;
    int32_t rc = 0;

    while (i < argc && argv[i][0] == '-' && argv[i][1] != '\0') {
        const char *f = argv[i] + 1;
        while (*f) {
            if (*f == 'r' || *f == 'R') rec = true;
            else if (*f == 'f') force = true;
            f++;
        }
        i++;
    }
    if (i >= argc) { err_puts("usage: rm [-rf] <path...>\n"); return 1; }

    for (; i < argc; i++) {
        char   full[SH_MAX_PATH];
        FSSpec spec;
        OSErr  err;
        resolve_path(argv[i], full, sizeof(full));
        if (rec) {
            int32_t r = rm_recursive(full);
            if (r != 0 && !force) {
                err_oserr(argv[i], (OSErr)r);
                rc = r;
            }
        } else {
            Str255 pp;
            c_to_p(full, pp);
            err = FSMakeFSSpec(0, 0, pp, &spec);
            if (err == noErr) err = FSpDelete(&spec);
            if (err != noErr && !force) {
                err_oserr(argv[i], err);
                rc = (int32_t)err;
            }
        }
    }
    return rc;
}

static int32_t cmd_find(int argc, char **argv, uint8_t *out, uint32_t *outLen, uint32_t cap)
{
    const char *rootArg = ".";
    const char *namePat = NULL;
    int         i = 1;
    DirFrame    stack[SH_MAX_DEPTH];
    int         sp = 0;
    char        full[SH_MAX_PATH];
    FSSpec      spec;
    CInfoPBRec  pb;
    Boolean     isDir = false;

    if (i < argc && argv[i][0] != '-') {
        rootArg = argv[i++];
    }
    while (i < argc) {
        if (streq(argv[i], "-name") && i + 1 < argc) {
            namePat = argv[i + 1];
            i += 2;
        } else {
            i++;
        }
    }

    resolve_path(rootArg, full, sizeof(full));
    if (stat_path(full, &spec, &pb, &isDir) != noErr || !isDir) {
        err_puts("find: directory not found\n");
        return 1;
    }

    stack[0].vRefNum = spec.vRefNum;
    stack[0].dirID   = pb.dirInfo.ioDrDirID;
    stack[0].index   = 1;
    scopy(stack[0].path, full, SH_MAX_PATH);
    ensure_trailing_colon(stack[0].path, SH_MAX_PATH);

    while (sp >= 0 && *outLen + 80 < cap) {
        CInfoPBRec cpb;
        Str63      name;
        char       nc[64];
        char       child[SH_MAX_PATH];
        Boolean    eDir;

        memset(&cpb, 0, sizeof(cpb));
        name[0] = 0;
        cpb.hFileInfo.ioNamePtr   = name;
        cpb.hFileInfo.ioVRefNum   = stack[sp].vRefNum;
        cpb.hFileInfo.ioDirID     = stack[sp].dirID;
        cpb.hFileInfo.ioFDirIndex = stack[sp].index++;
        if (PBGetCatInfoSync(&cpb) != noErr) {
            sp--;
            continue;
        }
        p_to_c(name, nc, sizeof(nc));
        scopy(child, stack[sp].path, sizeof(child));
        scopy(child + slen(child), nc, sizeof(child) - slen(child));
        eDir = (cpb.hFileInfo.ioFlAttrib & ioDirMask) != 0;
        if (!namePat || glob_match(namePat, nc)) {
            buf_puts(out, outLen, cap, child);
            if (eDir) buf_puts(out, outLen, cap, ":");
            buf_puts(out, outLen, cap, "\n");
        }
        if (eDir && sp + 1 < SH_MAX_DEPTH) {
            sp++;
            stack[sp].vRefNum = stack[sp - 1].vRefNum;
            stack[sp].dirID   = cpb.dirInfo.ioDrDirID;
            stack[sp].index   = 1;
            scopy(stack[sp].path, child, SH_MAX_PATH);
            ensure_trailing_colon(stack[sp].path, SH_MAX_PATH);
        }
    }
    return 0;
}

static int32_t copy_fork(short srcRef, short dstRef, long dstLen)
{
    uint8_t *buf = tx_payload_buf();
    OSErr    err;

    if (dstLen > 0) {
        (void)SetEOF(dstRef, dstLen);
        (void)SetFPos(dstRef, fsFromStart, 0);
    } else {
        (void)SetEOF(dstRef, 0);
        return 0;
    }
    for (;;) {
        long cnt = OS9D_MAX_PAYLOAD;
        err = FSRead(srcRef, &cnt, buf);
        if (cnt > 0) {
            long wc = cnt;
            OSErr werr = FSWrite(dstRef, &wc, buf);
            if (werr != noErr || wc != cnt) return (int32_t)(werr ? werr : ioErr);
        }
        if (err == eofErr) return 0;
        if (err != noErr) return (int32_t)err;
    }
}

static int32_t cmd_cp(int argc, char **argv)
{
    char       srcFull[SH_MAX_PATH], dstFull[SH_MAX_PATH];
    FSSpec     srcSpec, dstSpec;
    CInfoPBRec pb;
    Boolean    isDir = false;
    Str255     dp;
    short      sr = 0, dr = 0;
    OSErr      err;
    int32_t    rc = 0;

    if (argc < 3) { err_puts("usage: cp <src> <dst>\n"); return 1; }
    resolve_path(argv[1], srcFull, sizeof(srcFull));
    resolve_path(argv[2], dstFull, sizeof(dstFull));

    err = stat_path(srcFull, &srcSpec, &pb, &isDir);
    if (err != noErr) { err_oserr(argv[1], err); return (int32_t)err; }
    if (isDir) { err_puts("cp: source is a directory\n"); return 1; }

    c_to_p(dstFull, dp);
    err = FSMakeFSSpec(0, 0, dp, &dstSpec);
    if (err == noErr) {
        CInfoPBRec dpb;
        Boolean dDir = false;
        if (stat_path(dstFull, &dstSpec, &dpb, &dDir) == noErr && dDir) {
            char nc[64];
            p_to_c(srcSpec.name, nc, sizeof(nc));
            ensure_trailing_colon(dstFull, sizeof(dstFull));
            scopy(dstFull + slen(dstFull), nc, sizeof(dstFull) - slen(dstFull));
            c_to_p(dstFull, dp);
            err = FSMakeFSSpec(0, 0, dp, &dstSpec);
        }
    }
    if (err == fnfErr) {
        err = FSpCreate(&dstSpec, pb.hFileInfo.ioFlFndrInfo.fdCreator,
                        pb.hFileInfo.ioFlFndrInfo.fdType, smSystemScript);
    } else if (err == noErr) {
        if (srcSpec.vRefNum == dstSpec.vRefNum && srcSpec.parID == dstSpec.parID &&
            same_pstr_ci(srcSpec.name, dstSpec.name)) {
            err_puts("cp: src and dst are the same file\n");
            return 1;
        }
    }
    if (err != noErr) { err_oserr(argv[2], err); return (int32_t)err; }

    if (FSpOpenDF(&srcSpec, fsRdPerm, &sr) == noErr &&
        FSpOpenDF(&dstSpec, fsWrPerm, &dr) == noErr) {
        rc = copy_fork(sr, dr, pb.hFileInfo.ioFlLgLen);
    } else {
        rc = ioErr;
    }
    if (sr) FSClose(sr);
    if (dr) FSClose(dr);
    sr = dr = 0;

    if (rc == 0 && pb.hFileInfo.ioFlRLgLen > 0) {
        if (FSpOpenRF(&srcSpec, fsRdPerm, &sr) == noErr &&
            FSpOpenRF(&dstSpec, fsWrPerm, &dr) == noErr) {
            rc = copy_fork(sr, dr, pb.hFileInfo.ioFlRLgLen);
        } else {
            rc = ioErr;
        }
        if (sr) FSClose(sr);
        if (dr) FSClose(dr);
    }
    if (rc != 0) err_oserr("cp", (OSErr)rc);
    return rc;
}

static int32_t cmd_mv(int argc, char **argv)
{
    char       srcFull[SH_MAX_PATH], dstFull[SH_MAX_PATH];
    FSSpec     srcSpec, dstSpec;
    CInfoPBRec pb;
    Boolean    isDir = false;
    Str255     dp;
    OSErr      err;

    if (argc < 3) { err_puts("usage: mv <src> <dst>\n"); return 1; }
    resolve_path(argv[1], srcFull, sizeof(srcFull));
    resolve_path(argv[2], dstFull, sizeof(dstFull));

    err = stat_path(srcFull, &srcSpec, &pb, &isDir);
    if (err != noErr) { err_oserr(argv[1], err); return (int32_t)err; }

    c_to_p(dstFull, dp);
    err = FSMakeFSSpec(0, 0, dp, &dstSpec);
    if (err == noErr) {
        CInfoPBRec dpb;
        Boolean dDir = false;
        if (stat_path(dstFull, &dstSpec, &dpb, &dDir) == noErr && dDir) {
            char nc[64];
            p_to_c(srcSpec.name, nc, sizeof(nc));
            ensure_trailing_colon(dstFull, sizeof(dstFull));
            scopy(dstFull + slen(dstFull), nc, sizeof(dstFull) - slen(dstFull));
            c_to_p(dstFull, dp);
            err = FSMakeFSSpec(0, 0, dp, &dstSpec);
        }
    }
    if (err != noErr && err != fnfErr) { err_oserr(argv[2], err); return (int32_t)err; }

    if (srcSpec.vRefNum == dstSpec.vRefNum && srcSpec.parID == dstSpec.parID) {
        err = FSpRename(&srcSpec, dstSpec.name);
    } else {
        CMovePBRec cm;
        memset(&cm, 0, sizeof(cm));
        cm.ioVRefNum  = srcSpec.vRefNum;
        cm.ioDirID    = srcSpec.parID;
        cm.ioNamePtr  = srcSpec.name;
        cm.ioNewDirID = dstSpec.parID;
        err = PBCatMoveSync(&cm);
        if (err == noErr &&
            (srcSpec.name[0] != dstSpec.name[0] ||
             memcmp(&srcSpec.name[1], &dstSpec.name[1], srcSpec.name[0]) != 0)) {
            FSSpec moved = dstSpec;
            memcpy(moved.name, srcSpec.name, srcSpec.name[0] + 1);
            err = FSpRename(&moved, dstSpec.name);
        }
    }
    if (err != noErr) { err_oserr("mv", err); return (int32_t)err; }
    return 0;
}

static int32_t cmd_touch(int argc, char **argv)
{
    int i;
    if (argc < 2) { err_puts("usage: touch <path...>\n"); return 1; }
    for (i = 1; i < argc; i++) {
        char          full[SH_MAX_PATH];
        Str255        pp;
        FSSpec        spec;
        OSErr         err;
        unsigned long now = 0;

        resolve_path(argv[i], full, sizeof(full));
        c_to_p(full, pp);
        err = FSMakeFSSpec(0, 0, pp, &spec);
        if (err == fnfErr) {
            err = FSpCreate(&spec, 'ttxt', 'TEXT', smSystemScript);
        } else if (err == noErr) {
            CInfoPBRec pb;
            GetDateTime(&now);
            memset(&pb, 0, sizeof(pb));
            pb.hFileInfo.ioNamePtr = spec.name;
            pb.hFileInfo.ioVRefNum = spec.vRefNum;
            pb.hFileInfo.ioDirID   = spec.parID;
            err = PBGetCatInfoSync(&pb);
            if (err == noErr) {
                pb.hFileInfo.ioNamePtr   = spec.name;
                pb.hFileInfo.ioVRefNum   = spec.vRefNum;
                pb.hFileInfo.ioDirID     = spec.parID;
                pb.hFileInfo.ioFDirIndex = 0;
                pb.hFileInfo.ioFlMdDat   = now;
                err = PBSetCatInfoSync(&pb);
            }
        }
        if (err != noErr) { err_oserr(argv[i], err); return (int32_t)err; }
    }
    return 0;
}

static int32_t cmd_chmod(int argc, char **argv)
{
    Boolean lock;
    int     i;
    if (argc < 3) { err_puts("usage: chmod +w|-w|lock|unlock <path...>\n"); return 1; }
    if (streq(argv[1], "-w") || streq(argv[1], "lock")) lock = true;
    else if (streq(argv[1], "+w") || streq(argv[1], "unlock")) lock = false;
    else { err_puts("chmod: expected +w, -w, lock, or unlock\n"); return 1; }

    for (i = 2; i < argc; i++) {
        char   full[SH_MAX_PATH];
        Str255 pp;
        FSSpec spec;
        OSErr  err;
        resolve_path(argv[i], full, sizeof(full));
        c_to_p(full, pp);
        err = FSMakeFSSpec(0, 0, pp, &spec);
        if (err == noErr) err = lock ? FSpSetFLock(&spec) : FSpRstFLock(&spec);
        if (err != noErr) { err_oserr(argv[i], err); return (int32_t)err; }
    }
    return 0;
}

static OSType parse_fourcc(const char *s)
{
    uint8_t b[4] = {' ', ' ', ' ', ' '};
    int i;
    for (i = 0; i < 4 && s[i]; i++) b[i] = (uint8_t)s[i];
    return (OSType)rd_u32(b);
}

static int32_t cmd_settype(int argc, char **argv)
{
    char   full[SH_MAX_PATH];
    Str255 pp;
    FSSpec spec;
    FInfo  fi;
    OSErr  err;

    if (argc < 4) { err_puts("usage: settype <type> <creator> <path>\n"); return 1; }
    resolve_path(argv[3], full, sizeof(full));
    c_to_p(full, pp);
    err = FSMakeFSSpec(0, 0, pp, &spec);
    if (err == noErr) err = FSpGetFInfo(&spec, &fi);
    if (err == noErr) {
        fi.fdType    = parse_fourcc(argv[1]);
        fi.fdCreator = parse_fourcc(argv[2]);
        err = FSpSetFInfo(&spec, &fi);
    }
    if (err != noErr) { err_oserr(argv[3], err); return (int32_t)err; }
    return 0;
}

static int32_t cmd_ps(uint8_t *out, uint32_t *outLen, uint32_t cap)
{
    ProcessSerialNumber psn;
    ProcessInfoRec      info;
    Str63               name;
    char                nc[64];

    psn.highLongOfPSN = 0;
    psn.lowLongOfPSN  = kNoProcess;
    while (GetNextProcess(&psn) == noErr) {
        memset(&info, 0, sizeof(info));
        name[0] = 0;
        info.processInfoLength = sizeof(info);
        info.processName       = name;
        if (GetProcessInformation(&psn, &info) != noErr) continue;
        p_to_c(name, nc, sizeof(nc));
        buf_put_fourcc(out, outLen, cap, info.processSignature);
        buf_puts(out, outLen, cap, "/");
        buf_put_fourcc(out, outLen, cap, info.processType);
        buf_puts(out, outLen, cap, " ");
        buf_put_pad_u32(out, outLen, cap, info.processSize / 1024, 7);
        buf_puts(out, outLen, cap, "K (");
        buf_put_pad_u32(out, outLen, cap, info.processFreeMem / 1024, 6);
        buf_puts(out, outLen, cap, "K free) ");
        buf_puts(out, outLen, cap, nc);
        buf_puts(out, outLen, cap, "\n");
    }
    return 0;
}

static int32_t resolve_target_arg(const char *target, ProcessSerialNumber *psn)
{
    uint8_t  pl[272];
    uint32_t len = 0;

    memset(pl, 0, 12);
    if (slen(target) == 4) {
        OSType sig = parse_fourcc(target);
        wr_u32(pl + 8, (uint32_t)sig);
        len = 12;
    } else {
        uint32_t n = slen(target);
        if (n > 255) n = 255;
        pl[12] = (uint8_t)n;
        memcpy(pl + 13, target, n);
        len = 13 + n;
    }
    return proc_resolve_psn(pl, len, psn) ? 0 : procNotFound;
}

static int32_t cmd_launch(int argc, char **argv)
{
    Boolean             bg = false;
    int                 i = 1;
    char                full[SH_MAX_PATH];
    FSSpec              spec;
    CInfoPBRec          pb;
    Boolean             isDir = false;
    LaunchParamBlockRec lpb;
    OSErr               err;

    while (i < argc && streq(argv[i], "-bg")) { bg = true; i++; }
    if (i >= argc) { err_puts("usage: launch [-bg] <path>\n"); return 1; }
    resolve_path(argv[i], full, sizeof(full));
    err = stat_path(full, &spec, &pb, &isDir);
    if (err != noErr) { err_oserr(argv[i], err); return (int32_t)err; }
    if (isDir || pb.hFileInfo.ioFlFndrInfo.fdType != 'APPL') {
        err_puts("launch: not an application (APPL); use open\n");
        return 1;
    }
    memset(&lpb, 0, sizeof(lpb));
    lpb.launchBlockID      = extendedBlock;
    lpb.launchEPBLength    = extendedBlockLen;
    lpb.launchControlFlags = launchContinue | launchNoFileFlags | (bg ? launchDontSwitch : 0);
    lpb.launchAppSpec      = &spec;
    err = LaunchApplication(&lpb);
    if (err != noErr) { err_oserr("launch", err); return (int32_t)err; }
    return 0;
}

static int32_t cmd_open(int argc, char **argv)
{
    char           full[SH_MAX_PATH];
    FSSpec         spec;
    CInfoPBRec     pb;
    Boolean        isDir = false;
    OSErr          err;

    if (argc < 2) { err_puts("usage: open <file|folder|app>\n"); return 1; }
    resolve_path(argv[1], full, sizeof(full));
    err = stat_path(full, &spec, &pb, &isDir);
    if (err != noErr) { err_oserr(argv[1], err); return (int32_t)err; }

    /* Applications launch directly via Process Manager */
    if (!isDir && pb.hFileInfo.ioFlFndrInfo.fdType == 'APPL') {
        LaunchParamBlockRec lpb;
        memset(&lpb, 0, sizeof(lpb));
        lpb.launchBlockID      = extendedBlock;
        lpb.launchEPBLength    = extendedBlockLen;
        lpb.launchControlFlags = launchContinue | launchNoFileFlags;
        lpb.launchAppSpec      = &spec;
        err = LaunchApplication(&lpb);
        if (err != noErr) { err_oserr("open", err); return (int32_t)err; }
        return 0;
    }

    /* Documents, folders, and aliases go through Finder 'aevt'/'odoc' */
    {
        OSType        finderSig = 'MACS';
        AliasHandle   alias = NULL;
        AEAddressDesc target;
        AppleEvent    event, reply;
        AEDescList    list;
        AEDesc        aliasDesc;

        err = NewAliasMinimal(&spec, &alias);
        if (err != noErr || alias == NULL) { err_oserr("open", err ? err : memFullErr); return 1; }

        err = AECreateDesc(typeApplSignature, &finderSig, sizeof(finderSig), &target);
        if (err == noErr) {
            err = AECreateAppleEvent(kCoreEventClass, kAEOpenDocuments, &target,
                                     kAutoGenerateReturnID, kAnyTransactionID, &event);
            AEDisposeDesc(&target);
            if (err == noErr) {
                err = AECreateList(NULL, 0, false, &list);
                if (err == noErr) {
                    HLock((Handle)alias);
                    err = AECreateDesc(typeAlias, *alias, GetHandleSize((Handle)alias), &aliasDesc);
                    HUnlock((Handle)alias);
                    if (err == noErr) {
                        (void)AEPutDesc(&list, 0, &aliasDesc);
                        AEDisposeDesc(&aliasDesc);
                        err = AEPutParamDesc(&event, keyDirectObject, &list);
                    }
                    AEDisposeDesc(&list);
                }
                if (err == noErr) {
                    err = AESend(&event, &reply, kAENoReply | kAECanSwitchLayer,
                                 kAENormalPriority, kNoTimeOut, NULL, NULL);
                }
                AEDisposeDesc(&event);
            }
        }
        DisposeHandle((Handle)alias);
        if (err != noErr) { err_oserr("open", err); return (int32_t)err; }
    }
    return 0;
}

static int32_t cmd_select(int argc, char **argv)
{
    ProcessSerialNumber psn;
    OSErr err;
    if (argc < 2) { err_puts("usage: select <sig|name>\n"); return 1; }
    if (resolve_target_arg(argv[1], &psn) != 0) {
        err_oserr(argv[1], procNotFound);
        return procNotFound;
    }
    err = SetFrontProcess(&psn);
    if (err != noErr) { err_oserr("select", err); return (int32_t)err; }
    return 0;
}

static int32_t cmd_quit_app(int argc, char **argv)
{
    ProcessSerialNumber psn;
    AEAddressDesc       target;
    AppleEvent          event, reply;
    OSErr               err;

    if (argc < 2) { err_puts("usage: quit <sig|name>\n"); return 1; }
    if (resolve_target_arg(argv[1], &psn) != 0) {
        err_oserr(argv[1], procNotFound);
        return procNotFound;
    }
    err = AECreateDesc(typeProcessSerialNumber, &psn, sizeof(psn), &target);
    if (err == noErr) {
        err = AECreateAppleEvent(kCoreEventClass, kAEQuitApplication, &target,
                                 kAutoGenerateReturnID, kAnyTransactionID, &event);
        AEDisposeDesc(&target);
        if (err == noErr) {
            err = AESend(&event, &reply, kAENoReply | kAECanSwitchLayer,
                         kAENormalPriority, kNoTimeOut, NULL, NULL);
            AEDisposeDesc(&event);
        }
    }
    if (err != noErr) { err_oserr("quit", err); return (int32_t)err; }
    return 0;
}

static int32_t cmd_finder_evt(AEEventID evtID, const char *label)
{
    OSType        finderSig = 'MACS';
    AEAddressDesc target;
    AppleEvent    event, reply;
    OSErr         err;

    err = AECreateDesc(typeApplSignature, &finderSig, sizeof(finderSig), &target);
    if (err == noErr) {
        err = AECreateAppleEvent(kCoreEventClass, evtID, &target,
                                 kAutoGenerateReturnID, kAnyTransactionID, &event);
        AEDisposeDesc(&target);
        if (err == noErr) {
            err = AESend(&event, &reply, kAENoReply | kAECanSwitchLayer,
                         kAENormalPriority, kNoTimeOut, NULL, NULL);
            AEDisposeDesc(&event);
        }
    }
    if (err != noErr) { err_oserr(label, err); return (int32_t)err; }
    return 0;
}

static int32_t cmd_info_uname(Boolean shortUname, uint8_t *out, uint32_t *outLen, uint32_t cap)
{
    long sysVer = 0, ramTotal = 0;
    uint32_t ramFree = (uint32_t)FreeMem();
    uint32_t up = ((uint32_t)TickCount() - gStartTick) / 60;

    (void)Gestalt(gestaltSystemVersion, &sysVer);
    (void)Gestalt(gestaltPhysicalRAMSize, &ramTotal);
    if (shortUname) {
        buf_puts(out, outLen, cap, "MacOS ");
        buf_putu32(out, outLen, cap, (uint32_t)((sysVer >> 8) & 0xF));
        buf_puts(out, outLen, cap, ".");
        buf_putu32(out, outLen, cap, (uint32_t)((sysVer >> 4) & 0xF));
        buf_puts(out, outLen, cap, ".");
        buf_putu32(out, outLen, cap, (uint32_t)(sysVer & 0xF));
        buf_puts(out, outLen, cap, " PowerPC os9d v3\n");
    } else {
        buf_puts(out, outLen, cap, "os:     Mac OS 0x");
        buf_put_hex_byte(out, outLen, cap, (uint8_t)(sysVer >> 8));
        buf_put_hex_byte(out, outLen, cap, (uint8_t)(sysVer & 0xFF));
        buf_puts(out, outLen, cap, " (PowerPC)\n");
        buf_puts(out, outLen, cap, "heap:   ");
        buf_putu32(out, outLen, cap, ramFree / 1024);
        buf_puts(out, outLen, cap, " KB free\nram:    ");
        buf_putu32(out, outLen, cap, (uint32_t)ramTotal / (1024 * 1024));
        buf_puts(out, outLen, cap, " MB\nuptime: ");
        buf_putu32(out, outLen, cap, up);
        buf_puts(out, outLen, cap, " s\ncwd:    ");
        buf_puts(out, outLen, cap, gCwd);
        buf_puts(out, outLen, cap, "\n");
    }
    return 0;
}

static int32_t cmd_help(uint8_t *out, uint32_t *outLen, uint32_t cap)
{
    int i;
    buf_puts(out, outLen, cap, "Mac OS 9 native shell built-ins:\n  ");
    for (i = 0; kBuiltins[i] != NULL; i++) {
        if (i > 0) buf_puts(out, outLen, cap, (i % 8 == 0) ? "\n  " : " ");
        buf_puts(out, outLen, cap, kBuiltins[i]);
    }
    buf_puts(out, outLen, cap, "\nSupports: quotes, $VAR/$?/$PWD, ; && ||, |, < > >>, * ? globs\n");
    return 0;
}

/* ---- Tokenizer with quotes, escapes, and $VAR expansion ---- */

static uint32_t expand_var(const char *src, uint32_t *idx, char *dst, uint32_t cap)
{
    char     name[32];
    uint32_t ni = 0, out = 0;
    const char *val = NULL;
    char     statusBuf[16];

    if (src[*idx] == '?') {
        uint32_t n = 0;
        (*idx)++;
        buf_puti32((uint8_t *)statusBuf, &n, sizeof(statusBuf) - 1, gSh.lastStatus);
        statusBuf[n] = '\0';
        val = statusBuf;
    } else if (src[*idx] == '{') {
        (*idx)++;
        while (src[*idx] && src[*idx] != '}' && ni < sizeof(name) - 1) {
            name[ni++] = src[(*idx)++];
        }
        if (src[*idx] == '}') (*idx)++;
        name[ni] = '\0';
        if (streq(name, "?")) {
            uint32_t n = 0;
            buf_puti32((uint8_t *)statusBuf, &n, sizeof(statusBuf) - 1, gSh.lastStatus);
            statusBuf[n] = '\0';
            val = statusBuf;
        } else {
            val = env_get(name);
        }
    } else {
        while (((src[*idx] >= 'A' && src[*idx] <= 'Z') ||
                (src[*idx] >= 'a' && src[*idx] <= 'z') ||
                (src[*idx] >= '0' && src[*idx] <= '9') ||
                src[*idx] == '_') && ni < sizeof(name) - 1) {
            name[ni++] = src[(*idx)++];
        }
        name[ni] = '\0';
        if (ni == 0) {
            if (cap > 0) { dst[0] = '$'; return 1; }
            return 0;
        }
        val = env_get(name);
    }

    if (val != NULL) {
        while (val[out] && out < cap) {
            dst[out] = val[out];
            out++;
        }
    }
    return out;
}

/* Split next command segment terminated by ';', '&&', or '||' */
static Boolean next_cmd_segment(char *segOut, uint32_t cap, CmdSep *sepOut)
{
    uint32_t pos = gSh.linePos;
    uint32_t out = 0;
    Boolean  inS = false, inD = false;

    *sepOut = SEP_NONE;
    while (pos < gSh.lineLen && (gSh.line[pos] == ' ' || gSh.line[pos] == '\t')) pos++;
    if (pos >= gSh.lineLen || gSh.line[pos] == '#') {
        gSh.linePos = gSh.lineLen;
        return false;
    }

    while (pos < gSh.lineLen) {
        char c = gSh.line[pos];
        if (c == '\\' && !inS && pos + 1 < gSh.lineLen) {
            if (out + 2 < cap) { segOut[out++] = c; segOut[out++] = gSh.line[pos + 1]; }
            pos += 2;
            continue;
        }
        if (c == '\'' && !inD) inS = !inS;
        else if (c == '"' && !inS) inD = !inD;
        else if (!inS && !inD) {
            if (c == ';') { *sepOut = SEP_SEMI; pos++; break; }
            if (c == '&' && pos + 1 < gSh.lineLen && gSh.line[pos + 1] == '&') {
                *sepOut = SEP_AND; pos += 2; break;
            }
            if (c == '|' && pos + 1 < gSh.lineLen && gSh.line[pos + 1] == '|') {
                *sepOut = SEP_OR; pos += 2; break;
            }
            if (c == '#') { pos = gSh.lineLen; break; }
        }
        if (out + 1 < cap) segOut[out++] = c;
        pos++;
    }
    segOut[out] = '\0';
    gSh.linePos = pos;
    return (out > 0);
}

static int tokenize_stage(const char *stage, char *pool, uint32_t poolCap,
                          char *argv[SH_MAX_ARGS],
                          char inRedir[SH_MAX_PATH],
                          char outRedir[SH_MAX_PATH], Boolean *outAppend)
{
    uint32_t idx = 0, ppos = 0;
    int      argc = 0;
    Boolean  redirInNext = false, redirOutNext = false;

    inRedir[0] = '\0';
    outRedir[0] = '\0';
    *outAppend = false;

    while (stage[idx]) {
        char    *tokStart;
        Boolean  inS = false, inD = false;

        while (stage[idx] == ' ' || stage[idx] == '\t') idx++;
        if (!stage[idx]) break;

        if (!redirInNext && !redirOutNext) {
            if (stage[idx] == '<') { redirInNext = true; idx++; continue; }
            if (stage[idx] == '>') {
                redirOutNext = true;
                idx++;
                if (stage[idx] == '>') { *outAppend = true; idx++; }
                continue;
            }
        }

        if (ppos >= poolCap - 1) break;
        tokStart = pool + ppos;

        while (stage[idx]) {
            char c = stage[idx];
            if (!inS && !inD && (c == ' ' || c == '\t' || c == '<' || c == '>')) break;
            if (c == '\\' && !inS && stage[idx + 1]) {
                idx++;
                if (ppos < poolCap - 1) pool[ppos++] = stage[idx++];
                continue;
            }
            if (c == '\'' && !inD) { inS = !inS; idx++; continue; }
            if (c == '"' && !inS)  { inD = !inD; idx++; continue; }
            if (c == '$' && !inS) {
                idx++;
                ppos += expand_var(stage, &idx, pool + ppos, poolCap - 1 - ppos);
                continue;
            }
            if (ppos < poolCap - 1) pool[ppos++] = stage[idx++];
        }
        pool[ppos++] = '\0';

        if (redirInNext) {
            scopy(inRedir, tokStart, SH_MAX_PATH);
            redirInNext = false;
        } else if (redirOutNext) {
            scopy(outRedir, tokStart, SH_MAX_PATH);
            redirOutNext = false;
        } else if (argc < SH_MAX_ARGS - 1) {
            argv[argc++] = tokStart;
        }
    }
    argv[argc] = NULL;
    return argc;
}

/* ---- Execute a single stage (returns 0x7FFF0000 sentinel if async exec started) ---- */
#define RC_ASYNC_EXEC 0x7FFF0000

static int32_t run_stage(int argc, char **argv,
                         const uint8_t *inBuf, uint32_t inLen,
                         uint8_t *outBuf, uint32_t *outLen, uint32_t outCap,
                         const char *outRedir, Boolean outAppend)
{
    static char expandedArgs[SH_MAX_GLOB][SH_MAX_PATH];
    static char aBuf[SH_ALIAS_VAL_MAX];
    const char *aliasVal;
    char       *eq;
    char       *nargv[SH_MAX_ARGS];
    char       *globArgv[SH_MAX_ARGS];
    int         i, ga = 0;

    if (argc == 0) return 0;

    /* Handle VAR=value assignment */
    if (argc == 1) {
        eq = argv[0];
        while (*eq && *eq != '=') eq++;
        if (*eq == '=' && eq > argv[0]) {
            *eq = '\0';
            env_set(argv[0], eq + 1);
            return 0;
        }
    }

    /* Simple single-word alias expansion */
    aliasVal = alias_get(argv[0]);
    if (aliasVal != NULL) {
        int   na = 0;
        char *p;
        scopy(aBuf, aliasVal, sizeof(aBuf));
        p = aBuf;
        while (*p && na < SH_MAX_ARGS - 1) {
            while (*p == ' ' || *p == '\t') p++;
            if (!*p) break;
            nargv[na++] = p;
            while (*p && *p != ' ' && *p != '\t') p++;
            if (*p) *p++ = '\0';
        }
        if (na > 0) {
            for (i = 1; i < argc && na < SH_MAX_ARGS - 1; i++) nargv[na++] = argv[i];
            nargv[na] = NULL;
            argv = nargv;
            argc = na;
        }
    }

    /* Expand globs for file commands (skip grep/echo/exec/mpw/find) */
    if (streq(argv[0], "ls") || streq(argv[0], "ll") || streq(argv[0], "rm") ||
        streq(argv[0], "cat") || streq(argv[0], "stat") || streq(argv[0], "touch") ||
        streq(argv[0], "chmod") || streq(argv[0], "cp") || streq(argv[0], "mv")) {
        int gi = 0;
        globArgv[ga++] = argv[0];
        for (i = 1; i < argc && ga < SH_MAX_ARGS - 1; i++) {
            if (argv[i][0] != '-' && has_glob(argv[i]) && gi < SH_MAX_GLOB) {
                int n = expand_glob(argv[i], expandedArgs + gi, SH_MAX_GLOB - gi);
                int k;
                if (n == 0) {
                    globArgv[ga++] = argv[i];
                } else {
                    for (k = 0; k < n && ga < SH_MAX_ARGS - 1; k++) {
                        globArgv[ga++] = expandedArgs[gi++];
                    }
                }
            } else {
                globArgv[ga++] = argv[i];
            }
        }
        globArgv[ga] = NULL;
        argv = globArgv;
        argc = ga;
    }

    if (streq(argv[0], "pwd")) {
        buf_puts(outBuf, outLen, outCap, gCwd);
        buf_puts(outBuf, outLen, outCap, "\n");
        return 0;
    }
    if (streq(argv[0], "cd"))     return cmd_cd(argc, argv);
    if (streq(argv[0], "true"))   return 0;
    if (streq(argv[0], "false"))  return 1;
    if (streq(argv[0], "exit")) {
        scopy(gCwd, gHome, sizeof(gCwd));
        scopy(gOldCwd, gHome, sizeof(gOldCwd));
        return 0;
    }
    if (streq(argv[0], "clear")) {
        buf_puts(outBuf, outLen, outCap, "\x1b[2J\x1b[H");
        return 0;
    }
    if (streq(argv[0], "echo")) {
        Boolean nl = true;
        i = 1;
        if (i < argc && streq(argv[i], "-n")) { nl = false; i++; }
        for (; i < argc; i++) {
            if (i > (nl ? 1 : 2)) buf_puts(outBuf, outLen, outCap, " ");
            buf_puts(outBuf, outLen, outCap, argv[i]);
        }
        if (nl) buf_puts(outBuf, outLen, outCap, "\n");
        return 0;
    }
    if (streq(argv[0], "export")) {
        if (argc < 2) {
            for (i = 0; i < SH_MAX_ENV; i++) {
                if (gEnv[i].used) {
                    buf_puts(outBuf, outLen, outCap, gEnv[i].key);
                    buf_puts(outBuf, outLen, outCap, "=");
                    buf_puts(outBuf, outLen, outCap, gEnv[i].val);
                    buf_puts(outBuf, outLen, outCap, "\n");
                }
            }
            return 0;
        }
        for (i = 1; i < argc; i++) {
            eq = argv[i];
            while (*eq && *eq != '=') eq++;
            if (*eq == '=') {
                *eq = '\0';
                env_set(argv[i], eq + 1);
            }
        }
        return 0;
    }
    if (streq(argv[0], "unset")) {
        for (i = 1; i < argc; i++) env_unset(argv[i]);
        return 0;
    }
    if (streq(argv[0], "env")) {
        buf_puts(outBuf, outLen, outCap, "PWD="); buf_puts(outBuf, outLen, outCap, gCwd); buf_puts(outBuf, outLen, outCap, "\n");
        buf_puts(outBuf, outLen, outCap, "OLDPWD="); buf_puts(outBuf, outLen, outCap, gOldCwd); buf_puts(outBuf, outLen, outCap, "\n");
        buf_puts(outBuf, outLen, outCap, "HOME="); buf_puts(outBuf, outLen, outCap, gHome); buf_puts(outBuf, outLen, outCap, "\n");
        for (i = 0; i < SH_MAX_ENV; i++) {
            if (gEnv[i].used) {
                buf_puts(outBuf, outLen, outCap, gEnv[i].key);
                buf_puts(outBuf, outLen, outCap, "=");
                buf_puts(outBuf, outLen, outCap, gEnv[i].val);
                buf_puts(outBuf, outLen, outCap, "\n");
            }
        }
        return 0;
    }
    if (streq(argv[0], "alias")) {
        if (argc < 2) {
            for (i = 0; i < SH_MAX_ALIAS; i++) {
                if (gAliases[i].used) {
                    buf_puts(outBuf, outLen, outCap, gAliases[i].name);
                    buf_puts(outBuf, outLen, outCap, "='");
                    buf_puts(outBuf, outLen, outCap, gAliases[i].val);
                    buf_puts(outBuf, outLen, outCap, "'\n");
                }
            }
            return 0;
        }
        eq = argv[1];
        while (*eq && *eq != '=') eq++;
        if (*eq == '=') {
            *eq = '\0';
            alias_set(argv[1], eq + 1);
            return 0;
        }
        err_puts("usage: alias name=value\n");
        return 1;
    }
    if (streq(argv[0], "unalias")) {
        for (i = 1; i < argc; i++) alias_unset(argv[i]);
        return 0;
    }
    if (streq(argv[0], "help"))      return cmd_help(outBuf, outLen, outCap);
    if (streq(argv[0], "ls") || streq(argv[0], "ll"))
        return cmd_ls(argc, argv, outBuf, outLen, outCap);
    if (streq(argv[0], "stat"))      return cmd_stat(argc, argv, outBuf, outLen, outCap);
    if (streq(argv[0], "df"))        return cmd_df(outBuf, outLen, outCap);
    if (streq(argv[0], "cat"))       return cmd_cat(argc, argv, inBuf, inLen, outBuf, outLen, outCap);
    if (streq(argv[0], "head"))      return cmd_head_tail(false, argc, argv, inBuf, inLen, outBuf, outLen, outCap);
    if (streq(argv[0], "tail"))      return cmd_head_tail(true, argc, argv, inBuf, inLen, outBuf, outLen, outCap);
    if (streq(argv[0], "wc"))        return cmd_wc(argc, argv, inBuf, inLen, outBuf, outLen, outCap);
    if (streq(argv[0], "grep"))      return cmd_grep(argc, argv, inBuf, inLen, outBuf, outLen, outCap);
    if (streq(argv[0], "hexdump"))   return cmd_hexdump(argc, argv, inBuf, inLen, outBuf, outLen, outCap);
    if (streq(argv[0], "mkdir"))     return cmd_mkdir(argc, argv);
    if (streq(argv[0], "rm"))        return cmd_rm(argc, argv);
    if (streq(argv[0], "cp"))        return cmd_cp(argc, argv);
    if (streq(argv[0], "mv"))        return cmd_mv(argc, argv);
    if (streq(argv[0], "touch"))     return cmd_touch(argc, argv);
    if (streq(argv[0], "chmod"))     return cmd_chmod(argc, argv);
    if (streq(argv[0], "settype"))   return cmd_settype(argc, argv);
    if (streq(argv[0], "find"))      return cmd_find(argc, argv, outBuf, outLen, outCap);
    if (streq(argv[0], "ps"))        return cmd_ps(outBuf, outLen, outCap);
    if (streq(argv[0], "launch"))    return cmd_launch(argc, argv);
    if (streq(argv[0], "open"))      return cmd_open(argc, argv);
    if (streq(argv[0], "select"))    return cmd_select(argc, argv);
    if (streq(argv[0], "quit"))      return cmd_quit_app(argc, argv);
    if (streq(argv[0], "reboot"))    return cmd_finder_evt('rest', "reboot");
    if (streq(argv[0], "shutdown"))  return cmd_finder_evt('shut', "shutdown");
    if (streq(argv[0], "info"))      return cmd_info_uname(false, outBuf, outLen, outCap);
    if (streq(argv[0], "uname"))     return cmd_info_uname(true, outBuf, outLen, outCap);
    if (streq(argv[0], "free")) {
        buf_putu32(outBuf, outLen, outCap, (uint32_t)FreeMem() / 1024);
        buf_puts(outBuf, outLen, outCap, " KB free\n");
        return 0;
    }
    if (streq(argv[0], "uptime")) {
        buf_putu32(outBuf, outLen, outCap, ((uint32_t)TickCount() - gStartTick) / 60);
        buf_puts(outBuf, outLen, outCap, " s\n");
        return 0;
    }
    if (streq(argv[0], "date")) {
        unsigned long secs = 0;
        DateTimeRec   dt;
        GetDateTime(&secs);
        SecondsToDate(secs, &dt);
        buf_putu32(outBuf, outLen, outCap, (uint32_t)dt.year);
        buf_puts(outBuf, outLen, outCap, "-");
        if (dt.month < 10) buf_puts(outBuf, outLen, outCap, "0");
        buf_putu32(outBuf, outLen, outCap, (uint32_t)dt.month);
        buf_puts(outBuf, outLen, outCap, "-");
        if (dt.day < 10) buf_puts(outBuf, outLen, outCap, "0");
        buf_putu32(outBuf, outLen, outCap, (uint32_t)dt.day);
        buf_puts(outBuf, outLen, outCap, " ");
        if (dt.hour < 10) buf_puts(outBuf, outLen, outCap, "0");
        buf_putu32(outBuf, outLen, outCap, (uint32_t)dt.hour);
        buf_puts(outBuf, outLen, outCap, ":");
        if (dt.minute < 10) buf_puts(outBuf, outLen, outCap, "0");
        buf_putu32(outBuf, outLen, outCap, (uint32_t)dt.minute);
        buf_puts(outBuf, outLen, outCap, ":");
        if (dt.second < 10) buf_puts(outBuf, outLen, outCap, "0");
        buf_putu32(outBuf, outLen, outCap, (uint32_t)dt.second);
        buf_puts(outBuf, outLen, outCap, "\n");
        return 0;
    }
    if (streq(argv[0], "exec") || streq(argv[0], "mpw")) {
        char     mpwCmd[512];
        uint32_t ml = 0;
        int32_t  rc;
        for (i = 1; i < argc; i++) {
            if (i > 1 && ml < sizeof(mpwCmd) - 1) mpwCmd[ml++] = ' ';
            scopy(mpwCmd + ml, argv[i], sizeof(mpwCmd) - ml);
            ml = slen(mpwCmd);
        }
        if (ml == 0) { err_puts("usage: exec <mpw command>\n"); return 1; }
        rc = exec_submit_shell((const uint8_t *)mpwCmd, (uint16_t)ml, gSh.timeoutS);
        if (rc == 0) {
            gSh.execRedir  = (outRedir != NULL && outRedir[0] != '\0');
            gSh.execAppend = outAppend;
            if (gSh.execRedir) resolve_path(outRedir, gSh.execRedirPath, SH_MAX_PATH);
            return RC_ASYNC_EXEC;
        }
        err_puts(rc == ERR_NO_TOOLSERVER ? "ToolServer (MPSX) not running\n" : "exec failed\n");
        return rc;
    }

    err_puts("os9sh: command not found: ");
    err_puts(argv[0]);
    err_puts("\n");
    return 127;
}

static void run_pipeline_segment(char *seg)
{
    char    *stages[SH_MAX_STAGES];
    int      nStages = 0;
    char    *p = seg;
    Boolean  inS = false, inD = false;
    int      si;
    uint8_t *inBuf = gPipeA;
    uint32_t inLen = 0;
    uint8_t *outBuf = gPipeB;
    uint32_t outLen = 0;
    int32_t  rc = 0;

    stages[nStages++] = p;
    while (*p) {
        if (*p == '\\' && !inS && p[1]) { p += 2; continue; }
        if (*p == '\'' && !inD) inS = !inS;
        else if (*p == '"' && !inS) inD = !inD;
        else if (!inS && !inD && *p == '|' && nStages < SH_MAX_STAGES) {
            *p++ = '\0';
            stages[nStages++] = p;
            continue;
        }
        p++;
    }

    for (si = 0; si < nStages; si++) {
        char    pool[512];
        char   *argv[SH_MAX_ARGS];
        char    inRedir[SH_MAX_PATH];
        char    outRedir[SH_MAX_PATH];
        Boolean outAppend = false;
        int     argc = tokenize_stage(stages[si], pool, sizeof(pool),
                                      argv, inRedir, outRedir, &outAppend);
        if (argc == 0) continue;

        if (inRedir[0] != '\0') {
            char rfull[SH_MAX_PATH];
            resolve_path(inRedir, rfull, sizeof(rfull));
            if (!read_file_into(rfull, false, inBuf, SH_PIPE_CAP, &inLen)) {
                gSh.lastStatus = 1;
                return;
            }
        }

        outLen = 0;
        rc = run_stage(argc, argv, inBuf, inLen, outBuf, &outLen, SH_PIPE_CAP,
                       outRedir, outAppend);
        if (rc == RC_ASYNC_EXEC) {
            gSh.phase = SH_WAIT_EXEC;
            return;
        }
        if (outRedir[0] != '\0') {
            char wfull[SH_MAX_PATH];
            resolve_path(outRedir, wfull, sizeof(wfull));
            if (!write_file_bytes(wfull, outBuf, outLen, outAppend)) {
                rc = 1;
            }
            outLen = 0;
        }
        gSh.lastStatus = rc;

        /* Swap alternating pipe buffers */
        {
            uint8_t *tmp = inBuf;
            inBuf = outBuf;
            inLen = outLen;
            outBuf = tmp;
        }
    }

    gSh.outBuf  = inBuf;
    gSh.outLen  = inLen;
    gSh.outSent = 0;
}

void shell_init(void)
{
    HParamBlockRec hpb;
    Str63          vname;
    char           vc[64];

    memset(&gSh, 0, sizeof(gSh));
    memset(gEnv, 0, sizeof(gEnv));
    memset(gAliases, 0, sizeof(gAliases));

    scopy(gHome, "untitled:", sizeof(gHome));
    memset(&hpb, 0, sizeof(hpb));
    vname[0] = 0;
    hpb.volumeParam.ioNamePtr  = vname;
    hpb.volumeParam.ioVolIndex = 1;
    if (PBHGetVInfoSync(&hpb) == noErr && vname[0] > 0) {
        p_to_c(vname, vc, sizeof(vc));
        scopy(gHome, vc, sizeof(gHome));
        ensure_trailing_colon(gHome, sizeof(gHome));
    }
    scopy(gCwd, gHome, sizeof(gCwd));
    scopy(gOldCwd, gHome, sizeof(gOldCwd));
}

void shell_reset(void)
{
    gSh.phase   = SH_IDLE;
    gSh.outLen  = 0;
    gSh.outSent = 0;
    gSh.errLen  = 0;
    gSh.errSent = 0;
}

void shell_on_exec_done(int32_t status, const uint8_t *outBuf, uint32_t outLen,
                        const uint8_t *errBuf, uint32_t errLen, const char *errMsg)
{
    if (gSh.phase != SH_WAIT_EXEC) {
        return;
    }
    gSh.lastStatus = status;
    gSh.outBuf     = gPipeA;
    gSh.outLen     = 0;
    gSh.outSent    = 0;
    if (outBuf && outLen > 0) {
        append_normalized(gPipeA, &gSh.outLen, SH_PIPE_CAP, outBuf, outLen);
    }
    if (gSh.execRedir) {
        (void)write_file_bytes(gSh.execRedirPath, gPipeA, gSh.outLen, gSh.execAppend);
        gSh.outLen = 0;
        gSh.execRedir = false;
    }
    if (errBuf && errLen > 0) {
        append_normalized(gErrBuf, &gSh.errLen, SH_ERR_CAP, errBuf, errLen);
    } else if (errMsg) {
        err_puts(errMsg);
        err_puts("\n");
    }
    gSh.phase = (gSh.outLen > 0) ? SH_FLUSH_OUT :
                (gSh.errLen > 0) ? SH_FLUSH_ERR : SH_NEXT_CMD;
}

static void emit_eof(uint16_t seq)
{
    uint8_t *out = tx_payload_buf();
    uint8_t  clen = (uint8_t)slen(gCwd);
    wr_u32(out + 0, (uint32_t)gSh.lastStatus);
    out[4] = clen;
    if (clen > 0) memcpy(out + 5, gCwd, clen);
    tx_commit(OP_SHELL_EXEC, FLAG_RESP | FLAG_EOF, seq, (uint32_t)(5 + clen));
}

Boolean shell_poll(void)
{
    if (gSh.phase == SH_IDLE || gSh.phase == SH_WAIT_EXEC || tx_is_busy()) {
        return false;
    }

    if (gSh.phase == SH_FLUSH_OUT) {
        uint32_t rem = gSh.outLen - gSh.outSent;
        uint32_t chunk = (rem > OS9D_MAX_PAYLOAD - 1) ? (OS9D_MAX_PAYLOAD - 1) : rem;
        uint8_t *dst = tx_payload_buf();
        dst[0] = SHELL_STDOUT;
        memcpy(dst + 1, gSh.outBuf + gSh.outSent, chunk);
        gSh.outSent += chunk;
        tx_commit(OP_SHELL_EXEC, FLAG_RESP | FLAG_MORE, gSh.seq, 1 + chunk);
        if (gSh.outSent >= gSh.outLen) {
            gSh.outLen = 0; gSh.outSent = 0;
            gSh.phase = (gSh.errLen > 0) ? SH_FLUSH_ERR : SH_NEXT_CMD;
        }
        return true;
    }

    if (gSh.phase == SH_FLUSH_ERR) {
        uint32_t rem = gSh.errLen - gSh.errSent;
        uint32_t chunk = (rem > OS9D_MAX_PAYLOAD - 1) ? (OS9D_MAX_PAYLOAD - 1) : rem;
        uint8_t *dst = tx_payload_buf();
        dst[0] = SHELL_STDERR;
        memcpy(dst + 1, gErrBuf + gSh.errSent, chunk);
        gSh.errSent += chunk;
        tx_commit(OP_SHELL_EXEC, FLAG_RESP | FLAG_MORE, gSh.seq, 1 + chunk);
        if (gSh.errSent >= gSh.errLen) {
            gSh.errLen = 0; gSh.errSent = 0;
            gSh.phase = SH_NEXT_CMD;
        }
        return true;
    }

    if (gSh.phase == SH_NEXT_CMD) {
        char   seg[SH_MAX_LINE];
        CmdSep nextSep = SEP_NONE;

        while (next_cmd_segment(seg, sizeof(seg), &nextSep)) {
            Boolean run = true;
            if (gSh.prevSep == SEP_AND && gSh.lastStatus != 0) run = false;
            if (gSh.prevSep == SEP_OR  && gSh.lastStatus == 0) run = false;
            gSh.prevSep = nextSep;
            if (!run) continue;

            gSh.outLen = 0; gSh.outSent = 0;
            gSh.errLen = 0; gSh.errSent = 0;
            run_pipeline_segment(seg);
            if (gSh.phase == SH_WAIT_EXEC) {
                return true;
            }
            if (gSh.outLen > 0) {
                gSh.phase = SH_FLUSH_OUT;
                return true;
            }
            if (gSh.errLen > 0) {
                gSh.phase = SH_FLUSH_ERR;
                return true;
            }
        }
        gSh.phase = SH_SEND_EOF;
        return true;
    }

    if (gSh.phase == SH_SEND_EOF) {
        emit_eof(gSh.seq);
        gSh.phase = SH_IDLE;
        return true;
    }

    return false;
}

static void handle_complete(uint16_t seq, const uint8_t *payload, uint32_t len)
{
    uint16_t    llen;
    char        line[256];
    uint32_t    start = 0, i;
    const char *tok;
    uint32_t    tlen;
    Boolean     firstWord;
    uint8_t    *dst = tx_payload_buf();
    uint32_t    pos = 1;

    if (len < 2) {
        tx_send_err(OP_SHELL_COMPLETE, seq, ERR_BAD_FRAME, "short complete frame");
        return;
    }
    llen = rd_u16(payload);
    if (llen > 255 || (uint32_t)(2 + llen) > len) {
        tx_send_err(OP_SHELL_COMPLETE, seq, ERR_BAD_FRAME, "bad complete len");
        return;
    }
    memcpy(line, payload + 2, llen);
    line[llen] = '\0';

    /* Find start of token being completed */
    start = llen;
    while (start > 0 && line[start - 1] != ' ' && line[start - 1] != '\t' &&
           line[start - 1] != '|' && line[start - 1] != ';') {
        start--;
    }
    tok  = line + start;
    tlen = llen - start;

    firstWord = true;
    for (i = 0; i < start; i++) {
        if (line[i] != ' ' && line[i] != '\t') {
            if (line[i] == '|' || line[i] == ';') firstWord = true;
            else firstWord = false;
        }
    }

    dst[0] = (uint8_t)tlen;
    if (firstWord) {
        for (i = 0; kBuiltins[i] != NULL; i++) {
            const char *b = kBuiltins[i];
            uint32_t    bl = slen(b);
            if (bl >= tlen && contains_sub(b, tlen, tok, tlen, true)) {
                if (pos + bl + 1 < OS9D_MAX_PAYLOAD) {
                    memcpy(dst + pos, b, bl);
                    dst[pos + bl] = '\n';
                    pos += bl + 1;
                }
            }
        }
    } else {
        char       full[SH_MAX_PATH];
        char       dir[SH_MAX_PATH];
        const char *pfx = tok;
        uint32_t   pfxLen = tlen;
        uint32_t   lastColon = 0;
        Boolean    hasColon = false;
        FSSpec     spec;
        CInfoPBRec pb;
        Boolean    isDir = false;
        short      idx = 1;

        for (i = 0; i < tlen; i++) {
            if (tok[i] == ':') { lastColon = i; hasColon = true; }
        }
        if (hasColon) {
            char dirPart[SH_MAX_PATH];
            memcpy(dirPart, tok, lastColon + 1);
            dirPart[lastColon + 1] = '\0';
            resolve_path(dirPart, dir, sizeof(dir));
            pfx = tok + lastColon + 1;
            pfxLen = tlen - (lastColon + 1);
            dst[0] = (uint8_t)pfxLen;
        } else {
            scopy(dir, gCwd, sizeof(dir));
        }
        scopy(full, dir, sizeof(full));
        if (stat_path(full, &spec, &pb, &isDir) == noErr && isDir) {
            for (;;) {
                CInfoPBRec cpb;
                Str63      name;
                char       nc[64];
                Boolean    eDir;
                uint32_t   nl;

                memset(&cpb, 0, sizeof(cpb));
                name[0] = 0;
                cpb.hFileInfo.ioNamePtr   = name;
                cpb.hFileInfo.ioVRefNum   = spec.vRefNum;
                cpb.hFileInfo.ioDirID     = pb.dirInfo.ioDrDirID;
                cpb.hFileInfo.ioFDirIndex = idx++;
                if (PBGetCatInfoSync(&cpb) != noErr) break;
                p_to_c(name, nc, sizeof(nc));
                nl = slen(nc);
                if (nl >= pfxLen && contains_sub(nc, pfxLen, pfx, pfxLen, true)) {
                    eDir = (cpb.hFileInfo.ioFlAttrib & ioDirMask) != 0;
                    if (pos + nl + 2 < OS9D_MAX_PAYLOAD) {
                        memcpy(dst + pos, nc, nl);
                        pos += nl;
                        if (eDir) dst[pos++] = ':';
                        dst[pos++] = '\n';
                    }
                }
            }
        }
    }

    tx_commit(OP_SHELL_COMPLETE, FLAG_RESP, seq, pos);
}

void handle_shell(uint8_t op, uint8_t flags, uint16_t seq,
                  const uint8_t *payload, uint32_t len)
{
    uint16_t timeoutS, cmdLen;
    (void)flags;

    if (op == OP_SHELL_COMPLETE) {
        handle_complete(seq, payload, len);
        return;
    }
    if (op != OP_SHELL_EXEC || len < 4) {
        tx_send_err(op, seq, ERR_BAD_FRAME, "bad shell frame");
        return;
    }
    if (gSh.phase != SH_IDLE) {
        tx_send_err(op, seq, ERR_BUSY, "shell busy");
        return;
    }

    timeoutS = rd_u16(payload + 0);
    cmdLen   = rd_u16(payload + 2);
    if ((uint32_t)(4 + cmdLen) > len || cmdLen >= SH_MAX_LINE) {
        tx_send_err(op, seq, ERR_BAD_FRAME, "bad shell cmd len");
        return;
    }
    if (cmdLen == 0) {
        emit_eof(seq);
        return;
    }

    memcpy(gSh.line, payload + 4, cmdLen);
    gSh.line[cmdLen] = '\0';
    gSh.lineLen   = cmdLen;
    gSh.linePos   = 0;
    gSh.prevSep   = SEP_NONE;
    gSh.seq       = seq;
    gSh.timeoutS  = timeoutS ? timeoutS : OS9D_DEFAULT_EXEC_TO;
    gSh.outLen    = 0;
    gSh.outSent   = 0;
    gSh.errLen    = 0;
    gSh.errSent   = 0;
    gSh.execRedir = false;
    gSh.phase     = SH_NEXT_CMD;
}
