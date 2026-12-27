/*
 * os9d - Faceless PowerPC Mac OS 9 Remote Control Daemon
 *
 * Optimizations:
 *   - Zero-copy TX/RX buffers (tx_payload_buf() exposes gTxBuf + 8 directly).
 *   - Burst I/O drain loop (up to 32 iters / 33 ms) minimizes WaitNextEvent
 *     context-switch overhead during large file transfers while staying
 *     cooperative with Finder and ToolServer.
 *   - Pure non-blocking OpenTransport + kAEQueueReply ToolServer EXEC.
 *   - Static BSS ~80 KB total; SIZE partition 256 KB preferred / 192 KB min.
 */

#include "config.h"
#include "proto.h"
#include "transport.h"
#include "handlers.h"
#include "ui.h"

#include <Aliases.h>
#include <AppleEvents.h>
#include <Dialogs.h>
#include <Events.h>
#include <Files.h>
#include <Finder.h>
#include <Folders.h>
#include <Fonts.h>
#include <Memory.h>
#include <Menus.h>
#include <Processes.h>
#include <Quickdraw.h>
#include <Resources.h>
#include <Script.h>
#include <TextEdit.h>
#include <Windows.h>
#include <string.h>

uint32_t gStartTick = 0;

/* Static zero-copy frame buffers — zero per-request heap allocation */
static uint8_t  gRxBuf[OS9D_FRAME_BUF_SIZE];
static uint32_t gRxLen = 0;

static uint8_t  gTxBuf[OS9D_FRAME_BUF_SIZE];
static uint32_t gTxLen = 0;
static uint32_t gTxOff = 0;

static Boolean  gQuit        = false;
static Boolean  gDoRelaunch  = false;
static FSSpec   gRelaunchSpec;

FSSpec          gAppSpec;
Boolean         gHaveAppSpec = false;

void request_self_update(const FSSpec *relaunchSpec)
{
    if (relaunchSpec != NULL) {
        gRelaunchSpec = *relaunchSpec;
        gDoRelaunch   = true;
    }
}

static void cleanup_old_binary(void)
{
    FSSpec oldSpec;
    if (!gHaveAppSpec) {
        return;
    }
    if (FSMakeFSSpec(gAppSpec.vRefNum, gAppSpec.parID,
                     (ConstStr255Param)"\pos9d.old", &oldSpec) == noErr) {
        (void)FSpDelete(&oldSpec);
    }
}

/* Create a real Classic Mac OS 9 Finder alias in System Folder:Startup Items:
 * pointing to gAppSpec (keeps os9d.conf and self-update files out of Startup Items). */
static void ensure_startup_alias(void)
{
    short       vRef = 0;
    long        dirID = 0;
    FSSpec      aliasSpec;
    AliasHandle alias = NULL;
    FInfo       fi;
    short       refNum;

    if (!gHaveAppSpec) {
        return;
    }
    if (FindFolder(kOnSystemDisk, kStartupFolderType, kCreateFolder, &vRef, &dirID) != noErr) {
        return;
    }
    if (FSMakeFSSpec(vRef, dirID, gAppSpec.name, &aliasSpec) == noErr) {
        return; /* already installed */
    }
    if (NewAlias(NULL, &gAppSpec, &alias) != noErr || alias == NULL) {
        return;
    }
    FSpCreateResFile(&aliasSpec, 'OS9D', 'adrp', smSystemScript);
    if (ResError() != noErr) {
        DisposeHandle((Handle)alias);
        return;
    }
    refNum = FSpOpenResFile(&aliasSpec, fsWrPerm);
    if (refNum != -1) {
        AddResource((Handle)alias, 'alis', 0, gAppSpec.name);
        if (ResError() == noErr) {
            WriteResource((Handle)alias);
            alias = NULL; /* owned by Resource Manager now */
        }
        CloseResFile(refNum);
    }
    if (alias != NULL) {
        DisposeHandle((Handle)alias);
    }
    if (FSpGetFInfo(&aliasSpec, &fi) == noErr) {
        fi.fdType    = 'adrp';
        fi.fdCreator = 'OS9D';
        fi.fdFlags  |= kIsAlias;
        (void)FSpSetFInfo(&aliasSpec, &fi);
    }
}

Boolean tx_is_busy(void)
{
    return (gTxLen > 0);
}

uint8_t *tx_payload_buf(void)
{
    return gTxBuf + OS9D_HDR_SIZE;
}

void tx_commit(uint8_t op, uint8_t flags, uint16_t seq, uint32_t len)
{
    if (len > OS9D_MAX_PAYLOAD) {
        len = OS9D_MAX_PAYLOAD;
    }
    wr_u32(gTxBuf + 0, len);
    gTxBuf[4] = op;
    gTxBuf[5] = flags;
    wr_u16(gTxBuf + 6, seq);
    gTxLen = OS9D_HDR_SIZE + len;
    gTxOff = 0;
}

void tx_send_frame(uint8_t op, uint8_t flags, uint16_t seq,
                   const uint8_t *payload, uint32_t len)
{
    if (len > OS9D_MAX_PAYLOAD) {
        len = OS9D_MAX_PAYLOAD;
    }
    if (len > 0 && payload != NULL && payload != gTxBuf + OS9D_HDR_SIZE) {
        memcpy(gTxBuf + OS9D_HDR_SIZE, payload, len);
    }
    tx_commit(op, flags, seq, len);
}

void tx_send_ok(uint8_t op, uint16_t seq)
{
    tx_commit(op, FLAG_RESP, seq, 0);
}

void tx_send_err(uint8_t op, uint16_t seq, int32_t code, const char *msg)
{
    uint8_t *buf = gTxBuf + OS9D_HDR_SIZE;
    uint32_t mlen = 0;

    wr_u32(buf, (uint32_t)code);
    if (msg != NULL) {
        while (msg[mlen] && mlen < 124) {
            buf[4 + mlen] = (uint8_t)msg[mlen];
            mlen++;
        }
    }
    tx_commit(op, FLAG_RESP | FLAG_ERR, seq, 4 + mlen);
}

void handlers_reset(void)
{
    gRxLen = 0;
    gTxLen = 0;
    gTxOff = 0;
    fs_reset();
    exec_reset();
    proc_reset();
    input_reset();
    screen_reset();
    shell_reset();
}

Boolean handlers_poll(void)
{
    Boolean did = fs_poll();
    if (exec_poll()) {
        did = true;
    }
    if (proc_poll()) {
        did = true;
    }
    if (input_poll()) {
        did = true;
    }
    if (screen_poll()) {
        did = true;
    }
    if (shell_poll()) {
        did = true;
    }
    return did;
}

void handlers_dispatch(uint8_t op, uint8_t flags, uint16_t seq,
                       const uint8_t *payload, uint32_t len)
{
    ui_log_op(op, len);
    if (op >= 0x01 && op <= 0x0F) {
        handle_core(op, flags, seq, payload, len);
    } else if (op >= 0x10 && op <= 0x1F) {
        handle_fs(op, flags, seq, payload, len);
    } else if (op >= 0x20 && op <= 0x26 && op != OP_EXEC) {
        handle_proc(op, flags, seq, payload, len);
    } else if (op == OP_EXEC) {
        handle_exec(op, flags, seq, payload, len);
    } else if (op >= 0x30 && op <= 0x3F) {
        handle_input(op, flags, seq, payload, len);
    } else if (op == OP_SCREENSHOT) {
        handle_screen(op, flags, seq, payload, len);
    } else if (op == OP_WINBOUNDS) {
        exec_handle_winbounds(op, flags, seq, payload, len);
    } else if (op == OP_SHELL_EXEC || op == OP_SHELL_COMPLETE) {
        handle_shell(op, flags, seq, payload, len);
    } else {
        tx_send_err(op, seq, ERR_UNKNOWN_OP, "unknown opcode");
    }
}

void os9d_log(const char *msg)
{
    if (msg != NULL) {
        ui_log(msg);
    }
}

/* ---- Minimal os9d.conf parser (host=a.b.c.d, port=N) ---- */

static Boolean parse_ipv4(const char *s, uint32_t *out)
{
    uint32_t ip = 0;
    int      part;

    for (part = 0; part < 4; part++) {
        uint32_t val = 0;
        int      digits = 0;
        while (*s >= '0' && *s <= '9') {
            val = val * 10 + (uint32_t)(*s - '0');
            s++;
            digits++;
        }
        if (digits == 0 || val > 255) {
            return false;
        }
        ip = (ip << 8) | val;
        if (part < 3) {
            if (*s != '.') return false;
            s++;
        }
    }
    *out = ip;
    return true;
}

static void load_config(uint32_t *host_ip, uint16_t *port)
{
    ProcessSerialNumber me;
    ProcessInfoRec      info;
    FSSpec              appSpec, confSpec;
    short               refNum;
    char                buf[256];
    long                count = sizeof(buf) - 1;
    char               *p;

    *host_ip = OS9D_DEFAULT_HOST_IP;
    *port    = OS9D_DEFAULT_PORT;

    me.highLongOfPSN = 0;
    me.lowLongOfPSN  = kCurrentProcess;
    memset(&info, 0, sizeof(info));
    info.processInfoLength = sizeof(info);
    info.processAppSpec    = &appSpec;
    if (GetProcessInformation(&me, &info) != noErr) {
        return;
    }
    gAppSpec = appSpec;
    gHaveAppSpec = true;
    os9d_log("boot");

    if (FSMakeFSSpec(appSpec.vRefNum, appSpec.parID, OS9D_CONF_NAME, &confSpec) != noErr) {
        return;
    }
    if (FSpOpenDF(&confSpec, fsRdPerm, &refNum) != noErr) {
        return;
    }
    (void)FSRead(refNum, &count, buf);
    (void)FSClose(refNum);
    if (count <= 0) {
        return;
    }
    buf[count] = '\0';

    p = buf;
    while (*p) {
        while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
        if (strncmp(p, "host=", 5) == 0) {
            uint32_t ip;
            if (parse_ipv4(p + 5, &ip)) {
                *host_ip = ip;
            }
        } else if (strncmp(p, "port=", 5) == 0) {
            uint32_t v = 0;
            char *q = p + 5;
            while (*q >= '0' && *q <= '9') {
                v = v * 10 + (uint32_t)(*q - '0');
                q++;
            }
            if (v > 0 && v < 65536) {
                *port = (uint16_t)v;
            }
        }
        while (*p && *p != '\r' && *p != '\n') p++;
    }
}

/* ---- Cooperative Apple Event quit handler ---- */

static pascal OSErr handle_ae_quit(const AppleEvent *event, AppleEvent *reply, long refcon)
{
    (void)event; (void)reply; (void)refcon;
    gQuit = true;
    return noErr;
}

/* ---- Non-blocking RX / TX pump ---- */

static Boolean pump_io(void)
{
    Boolean didWork = false;

    /* Flush pending TX frame first */
    if (gTxLen > 0) {
        int32_t n = net_send(gTxBuf + gTxOff, gTxLen - gTxOff);
        if (n > 0) {
            gTxOff += (uint32_t)n;
            didWork = true;
            if (gTxOff >= gTxLen) {
                gTxLen = 0;
                gTxOff = 0;
            }
        } else if (n < 0) {
            handlers_reset();
            return false;
        }
    }

    /* Read incoming bytes if TX is clear (strict backpressure, zero queuing) */
    if (gTxLen == 0) {
        uint32_t want;
        int32_t  n;

        if (gRxLen < OS9D_HDR_SIZE) {
            want = OS9D_HDR_SIZE - gRxLen;
        } else {
            uint32_t plen = rd_u32(gRxBuf);
            if (plen > OS9D_MAX_PAYLOAD) {
                net_drop();
                handlers_reset();
                return false;
            }
            want = (OS9D_HDR_SIZE + plen) - gRxLen;
        }

        if (want > 0) {
            n = net_recv(gRxBuf + gRxLen, want);
            if (n > 0) {
                gRxLen += (uint32_t)n;
                didWork = true;
            } else if (n < 0) {
                handlers_reset();
                return false;
            }
        }

        if (gRxLen >= OS9D_HDR_SIZE) {
            uint32_t plen = rd_u32(gRxBuf);
            if (gRxLen == OS9D_HDR_SIZE + plen) {
                uint8_t  op    = gRxBuf[4];
                uint8_t  flags = gRxBuf[5];
                uint16_t seq   = rd_u16(gRxBuf + 6);
                gRxLen = 0;
                handlers_dispatch(op, flags, seq, gRxBuf + OS9D_HDR_SIZE, plen);
                didWork = true;
            }
        }
    }

    return didWork;
}

int main(void)
{
    uint32_t    hostIP;
    uint16_t    port;
    EventRecord evt;
    NetState    prevState = NET_IDLE;

    gStartTick = (uint32_t)TickCount();

    MaxApplZone();
    InitGraf(&qd.thePort);
    InitFonts();
    InitWindows();
    InitMenus();
    TEInit();
    InitDialogs(NULL);
    ui_init();
    ui_set_status("starting...");

    (void)AEInstallEventHandler(kCoreEventClass, kAEQuitApplication,
                                NewAEEventHandlerUPP(handle_ae_quit), 0, false);
    exec_init();
    shell_init();

    load_config(&hostIP, &port);
    cleanup_old_binary();
    ensure_startup_alias();
    if (net_init(hostIP, port) != noErr) {
        ui_set_status("OT init failed");
        ui_shutdown();
        return 1;
    }
    ui_set_status("connecting...");

    while (!gQuit) {
        Boolean  active = false;
        NetState st     = net_poll();

        if (prevState != st) {
            if (prevState == NET_CONNECTED && st != NET_CONNECTED) {
                handlers_reset();
            }
            switch (st) {
            case NET_CONNECTED:  ui_set_status("connected"); break;
            case NET_CONNECTING: ui_set_status("connecting..."); break;
            case NET_WAIT_RETRY: ui_set_status("retry wait"); break;
            default:             ui_set_status("idle"); break;
            }
            prevState = st;
        }

        if (st == NET_CONNECTED) {
            uint32_t burstStart = (uint32_t)TickCount();
            int      iter;

            /* Bounded burst loop: maximize MB/s without starving Finder/ToolServer */
            for (iter = 0; iter < OS9D_BURST_MAX_ITERS; iter++) {
                Boolean did = pump_io();
                if (handlers_poll()) {
                    did = true;
                }
                if (!did) {
                    break;
                }
                active = true;
                if (((uint32_t)TickCount() - burstStart) >= OS9D_BURST_MAX_TICKS) {
                    break;
                }
            }
            if (gTxLen > 0 || gRxLen > 0) {
                active = true;
            }
        }

        if (gDoRelaunch && (gTxLen == 0 || st != NET_CONNECTED)) {
            gQuit = true;
        }

        if (!gQuit && WaitNextEvent(everyEvent, &evt,
                          active ? OS9D_BUSY_SLEEP_TICKS : OS9D_IDLE_SLEEP_TICKS,
                          NULL)) {
            if (evt.what == kHighLevelEvent) {
                (void)AEProcessAppleEvent(&evt);
            } else {
                ui_handle_event(&evt, &gQuit);
            }
        }
    }

    handlers_reset();
    net_shutdown();
    ui_shutdown();

    if (gDoRelaunch) {
        LaunchParamBlockRec lpb;
        memset(&lpb, 0, sizeof(lpb));
        lpb.launchBlockID      = extendedBlock;
        lpb.launchEPBLength    = extendedBlockLen;
        lpb.launchControlFlags = launchContinue | launchNoFileFlags;
        lpb.launchAppSpec      = &gRelaunchSpec;
        (void)LaunchApplication(&lpb);
    }
    return 0;
}
