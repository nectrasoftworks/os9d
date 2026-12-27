#ifndef OS9D_PROTO_H
#define OS9D_PROTO_H

#include <stdint.h>

#define OS9D_PROTO_VER      3

/* Header layout: [len:4][op:1][flags:1][seq:2] (big-endian) */
#define FLAG_RESP           0x01
#define FLAG_ERR            0x02
#define FLAG_MORE           0x04
#define FLAG_EOF            0x08
#define FLAG_RSRC           0x10
#define FLAG_CHECKSUM       0x20  /* GET/PUT carries Adler-32 checksum */
#define FLAG_APPEND         0x40  /* PUT_BEGIN appends instead of truncating */

/* Core opcodes */
#define OP_PING             0x01
#define OP_INFO             0x02
#define OP_REBOOT           0x03
#define OP_SHUTDOWN         0x04
#define OP_SELF_UPDATE      0x05

/* Filesystem opcodes */
#define OP_STAT             0x10
#define OP_LS               0x11
#define OP_GET              0x12
#define OP_PUT_BEGIN        0x13
#define OP_PUT_DATA         0x14
#define OP_MKDIR            0x15
#define OP_RM               0x16
#define OP_MV               0x17
#define OP_PUT_ABORT        0x18
#define OP_CP               0x19
#define OP_LOCK             0x1A
#define OP_TOUCH            0x1B
#define OP_CHTYPE           0x1C
#define OP_DF               0x1D

/* Process & Execution opcodes */
#define OP_PS               0x20
#define OP_LAUNCH           0x21
#define OP_QUIT             0x22
#define OP_KILL             0x23
#define OP_EXEC             0x24
#define OP_SELECT           0x25
#define OP_FORCEQUIT        0x26

/* Input injection opcodes */
#define OP_MOVE             0x30
#define OP_CLICK            0x31
#define OP_KEY              0x32
#define OP_TYPE             0x33

/* Screen capture opcodes */
#define OP_SCREENSHOT       0x40
#define OP_WINBOUNDS        0x41

/* Native Mac OS 9 shell opcodes */
#define OP_SHELL_EXEC       0x50
#define OP_SHELL_COMPLETE   0x51

/* OP_SHELL_EXEC stream IDs (first byte of FLAG_MORE payload) */
#define SHELL_STDOUT        1
#define SHELL_STDERR        2

/* Input modifier bitmask (wire flags) */
#define MOD_CMD             0x01
#define MOD_SHIFT           0x02
#define MOD_OPT             0x04
#define MOD_CTRL            0x08

/* Protocol error codes (Mac OSErr codes are passed directly when < -10) */
#define ERR_BAD_FRAME       (-1)
#define ERR_UNKNOWN_OP      (-2)
#define ERR_BUSY            (-3)
#define ERR_TIMEOUT         (-4)
#define ERR_TOO_LARGE       (-5)
#define ERR_NO_TOOLSERVER   (-6)
#define ERR_LEN_MISMATCH    (-7)
#define ERR_CHECKSUM        (-8)

/* Inline big-endian helpers (PowerPC is native big-endian, zero byte-swap cost) */
static inline uint16_t rd_u16(const uint8_t *p) {
#if defined(__BIG_ENDIAN__) || defined(__PPC__) || defined(__powerpc__)
    uint16_t v;
    __builtin_memcpy(&v, p, 2);
    return v;
#else
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
#endif
}

static inline uint32_t rd_u32(const uint8_t *p) {
#if defined(__BIG_ENDIAN__) || defined(__PPC__) || defined(__powerpc__)
    uint32_t v;
    __builtin_memcpy(&v, p, 4);
    return v;
#else
    return ((uint32_t)p[0] << 24) |
           ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  |
           ((uint32_t)p[3]);
#endif
}

static inline void wr_u16(uint8_t *p, uint16_t v) {
#if defined(__BIG_ENDIAN__) || defined(__PPC__) || defined(__powerpc__)
    __builtin_memcpy(p, &v, 2);
#else
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)(v & 0xFF);
#endif
}

static inline void wr_u32(uint8_t *p, uint32_t v) {
#if defined(__BIG_ENDIAN__) || defined(__PPC__) || defined(__powerpc__)
    __builtin_memcpy(p, &v, 4);
#else
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)((v >> 16) & 0xFF);
    p[2] = (uint8_t)((v >> 8) & 0xFF);
    p[3] = (uint8_t)(v & 0xFF);
#endif
}

/*
 * Fast unrolled Adler-32 (RFC 1950) — zero lookup tables, zero cache pressure.
 * Uses the standard NMAX=5552 deferred modulo trick so the inner loop is pure
 * integer additions (blazingly fast on PowerPC G3/G4).
 */
static inline uint32_t adler32_update(uint32_t adler, const uint8_t *buf, uint32_t len) {
    uint32_t s1 = adler & 0xFFFFu;
    uint32_t s2 = (adler >> 16) & 0xFFFFu;

    while (len > 0) {
        uint32_t tlen = (len > 5552u) ? 5552u : len;
        len -= tlen;
        while (tlen >= 8u) {
            s1 += buf[0]; s2 += s1;
            s1 += buf[1]; s2 += s1;
            s1 += buf[2]; s2 += s1;
            s1 += buf[3]; s2 += s1;
            s1 += buf[4]; s2 += s1;
            s1 += buf[5]; s2 += s1;
            s1 += buf[6]; s2 += s1;
            s1 += buf[7]; s2 += s1;
            buf += 8;
            tlen -= 8;
        }
        while (tlen > 0) {
            s1 += *buf++;
            s2 += s1;
            tlen--;
        }
        s1 %= 65521u;
        s2 %= 65521u;
    }
    return (s2 << 16) | s1;
}

#endif /* OS9D_PROTO_H */
