/*
 * os9d - Process management handlers: PS, LAUNCH, QUIT, KILL
 */

#include "handlers.h"
#include "proto.h"
#include "config.h"

#include <AppleEvents.h>
#include <Events.h>
#include <Files.h>
#include <Menus.h>
#include <Processes.h>
#include <Quickdraw.h>
#include <string.h>

typedef enum {
    FQ_IDLE = 0,
    FQ_SEND_CHORD,
    FQ_CLICK_CONFIRM
} FqStage;

typedef struct {
    FqStage  stage;
    uint16_t seq;
    uint32_t nextTick;
} FqState;

static FqState gFq;

static void fq_click_point(short *h, short *v)
{
    GDHandle gd = GetMainDevice();
    Rect     r;
    short    mbar = GetMBarHeight();
    if (gd != NULL) {
        r = (**gd).gdRect;
    } else {
        SetRect(&r, 0, 0, 640, 480);
    }
    /* Mac OS 9 Force Quit dialog button position (centered 445x122 alert) */
    *h = (short)((r.left + r.right) / 2 + 105);
    *v = (short)(r.top + mbar + (r.bottom - r.top - mbar - 122) / 5 + 97);
}

void proc_reset(void)
{
    gFq.stage = FQ_IDLE;
}

Boolean proc_poll(void)
{
    uint32_t now;
    if (gFq.stage == FQ_IDLE) {
        return false;
    }
    now = (uint32_t)TickCount();
    if ((int32_t)(now - gFq.nextTick) < 0) {
        return false;
    }
    if (gFq.stage == FQ_SEND_CHORD) {
        /* Post Cmd-Opt-Esc to raise Mac OS 9 native Force Quit alert */
        input_trigger_key(0x35, 0x1B, MOD_CMD | MOD_OPT);
        gFq.stage    = FQ_CLICK_CONFIRM;
        gFq.nextTick = now + 45; /* ~750 ms for alert to appear */
        return true;
    }
    if (gFq.stage == FQ_CLICK_CONFIRM) {
        short h, v;
        if (tx_is_busy()) {
            return false;
        }
        fq_click_point(&h, &v);
        input_trigger_click(h, v);
        gFq.stage = FQ_IDLE;
        tx_send_ok(OP_FORCEQUIT, gFq.seq);
        return true;
    }
    return false;
}

static Boolean find_psn_by_sig(OSType sig, ProcessSerialNumber *out)
{
    ProcessSerialNumber psn;
    ProcessInfoRec      info;

    psn.highLongOfPSN = 0;
    psn.lowLongOfPSN  = kNoProcess;
    while (GetNextProcess(&psn) == noErr) {
        memset(&info, 0, sizeof(info));
        info.processInfoLength = sizeof(info);
        if (GetProcessInformation(&psn, &info) == noErr &&
            info.processSignature == sig) {
            *out = psn;
            return true;
        }
    }
    return false;
}

static Boolean find_psn_by_name(const uint8_t *target, uint8_t tlen, ProcessSerialNumber *out)
{
    ProcessSerialNumber psn;
    ProcessInfoRec      info;
    Str63               name;

    psn.highLongOfPSN = 0;
    psn.lowLongOfPSN  = kNoProcess;
    while (GetNextProcess(&psn) == noErr) {
        memset(&info, 0, sizeof(info));
        name[0] = 0;
        info.processInfoLength = sizeof(info);
        info.processName       = name;
        if (GetProcessInformation(&psn, &info) == noErr && name[0] == tlen) {
            uint8_t i;
            Boolean eq = true;
            for (i = 0; i < tlen; i++) {
                uint8_t a = name[1 + i];
                uint8_t b = target[i];
                if (a >= 'A' && a <= 'Z') a = (uint8_t)(a + 32);
                if (b >= 'A' && b <= 'Z') b = (uint8_t)(b + 32);
                if (a != b) { eq = false; break; }
            }
            if (eq) {
                *out = psn;
                return true;
            }
        }
    }
    return false;
}

Boolean proc_resolve_psn(const uint8_t *payload, uint32_t len,
                         ProcessSerialNumber *out)
{
    if (len < 8) {
        return false;
    }
    out->highLongOfPSN = rd_u32(payload + 0);
    out->lowLongOfPSN  = rd_u32(payload + 4);
    if (out->highLongOfPSN != 0 || out->lowLongOfPSN != 0) {
        return true;
    }
    if (len >= 12 && rd_u32(payload + 8) != 0) {
        return find_psn_by_sig((OSType)rd_u32(payload + 8), out);
    }
    if (len >= 13 && payload[12] > 0 && (uint32_t)(13 + payload[12]) <= len) {
        return find_psn_by_name(payload + 13, payload[12], out);
    }
    return false;
}

static OSErr send_quit_ae(const ProcessSerialNumber *psn)
{
    AEAddressDesc target;
    AppleEvent    event, reply;
    OSErr         err;

    err = AECreateDesc(typeProcessSerialNumber, psn, sizeof(*psn), &target);
    if (err != noErr) {
        return err;
    }
    err = AECreateAppleEvent(kCoreEventClass, kAEQuitApplication, &target,
                             kAutoGenerateReturnID, kAnyTransactionID, &event);
    AEDisposeDesc(&target);
    if (err != noErr) {
        return err;
    }
    err = AESend(&event, &reply, kAENoReply | kAECanSwitchLayer,
                 kAENormalPriority, kNoTimeOut, NULL, NULL);
    AEDisposeDesc(&event);
    return err;
}

void handle_proc(uint8_t op, uint8_t flags, uint16_t seq,
                 const uint8_t *payload, uint32_t len)
{
    (void)flags;

    switch (op) {
    case OP_PS: {
        uint8_t            *buf = tx_payload_buf();
        ProcessSerialNumber psn;
        ProcessInfoRec      info;
        Str63               name;
        uint32_t            pos = 2;
        uint16_t            count = 0;

        psn.highLongOfPSN = 0;
        psn.lowLongOfPSN  = kNoProcess;

        while (GetNextProcess(&psn) == noErr) {
            uint8_t nlen;
            memset(&info, 0, sizeof(info));
            name[0] = 0;
            info.processInfoLength = sizeof(info);
            info.processName       = name;

            if (GetProcessInformation(&psn, &info) != noErr) {
                continue;
            }
            nlen = name[0];
            if (nlen > 63) nlen = 63;
            if (pos + 25 + nlen > OS9D_MAX_PAYLOAD) {
                break;
            }
            wr_u32(buf + pos + 0,  info.processNumber.highLongOfPSN);
            wr_u32(buf + pos + 4,  info.processNumber.lowLongOfPSN);
            wr_u32(buf + pos + 8,  (uint32_t)info.processSignature);
            wr_u32(buf + pos + 12, (uint32_t)info.processType);
            wr_u32(buf + pos + 16, info.processSize);
            wr_u32(buf + pos + 20, info.processFreeMem);
            buf[pos + 24] = nlen;
            if (nlen > 0) {
                memcpy(buf + pos + 25, &name[1], nlen);
            }
            pos += (uint32_t)(25 + nlen);
            count++;
        }

        wr_u16(buf, count);
        tx_commit(OP_PS, FLAG_RESP, seq, pos);
        break;
    }

    case OP_LAUNCH: {
        uint8_t              lflags;
        uint8_t              plen;
        Str255               ppath;
        FSSpec               spec;
        LaunchParamBlockRec  lpb;
        OSErr                err;
        uint8_t              out[8];

        if (len < 2) {
            tx_send_err(op, seq, ERR_BAD_FRAME, "short launch frame");
            return;
        }
        lflags = payload[0];
        plen   = payload[1];
        if ((uint32_t)(2 + plen) > len || plen == 0) {
            tx_send_err(op, seq, ERR_BAD_FRAME, "bad launch path");
            return;
        }
        ppath[0] = plen;
        memcpy(&ppath[1], payload + 2, plen);

        err = FSMakeFSSpec(0, 0, ppath, &spec);
        if (err != noErr) {
            tx_send_err(op, seq, (int32_t)err, "app not found");
            return;
        }

        /* Guard against calling LaunchApplication() on a document or folder */
        {
            CInfoPBRec pb;
            memset(&pb, 0, sizeof(pb));
            pb.hFileInfo.ioNamePtr = spec.name;
            pb.hFileInfo.ioVRefNum = spec.vRefNum;
            pb.hFileInfo.ioDirID   = spec.parID;
            err = PBGetCatInfoSync(&pb);
            if (err != noErr) {
                tx_send_err(op, seq, (int32_t)err, "stat app failed");
                return;
            }
            if ((pb.hFileInfo.ioFlAttrib & ioDirMask) != 0 ||
                pb.hFileInfo.ioFlFndrInfo.fdType != 'APPL') {
                tx_send_err(op, seq, ERR_BAD_FRAME, "not an application (APPL)");
                return;
            }
        }

        memset(&lpb, 0, sizeof(lpb));
        lpb.launchBlockID      = extendedBlock;
        lpb.launchEPBLength    = extendedBlockLen;
        lpb.launchControlFlags = launchContinue | launchNoFileFlags |
                                 ((lflags & 0x01) ? launchDontSwitch : 0);
        lpb.launchAppSpec      = &spec;

        err = LaunchApplication(&lpb);
        if (err != noErr) {
            tx_send_err(op, seq, (int32_t)err, "LaunchApplication failed");
            return;
        }

        wr_u32(out + 0, lpb.launchProcessSN.highLongOfPSN);
        wr_u32(out + 4, lpb.launchProcessSN.lowLongOfPSN);
        tx_send_frame(OP_LAUNCH, FLAG_RESP, seq, out, 8);
        break;
    }

    case OP_QUIT: {
        ProcessSerialNumber psn;
        OSErr               err;

        if (len < 8) {
            tx_send_err(op, seq, ERR_BAD_FRAME, "short quit frame");
            return;
        }
        psn.highLongOfPSN = rd_u32(payload + 0);
        psn.lowLongOfPSN  = rd_u32(payload + 4);
        if (psn.highLongOfPSN == 0 && psn.lowLongOfPSN == 0) {
            if (len < 12) {
                tx_send_err(op, seq, ERR_BAD_FRAME, "missing sig");
                return;
            }
            if (!find_psn_by_sig((OSType)rd_u32(payload + 8), &psn)) {
                tx_send_err(op, seq, procNotFound, "process not found");
                return;
            }
        }
        err = send_quit_ae(&psn);
        if (err == noErr) {
            tx_send_ok(OP_QUIT, seq);
        } else {
            tx_send_err(op, seq, (int32_t)err, "quit AE failed");
        }
        break;
    }

    case OP_KILL: {
        ProcessSerialNumber psn;
        OSErr               err;

        if (len < 8) {
            tx_send_err(op, seq, ERR_BAD_FRAME, "short kill frame");
            return;
        }
        psn.highLongOfPSN = rd_u32(payload + 0);
        psn.lowLongOfPSN  = rd_u32(payload + 4);
        /* Classic Mac OS 9 Process Manager has no KillProcess(); send quit AE. */
        err = send_quit_ae(&psn);
        if (err == noErr) {
            tx_send_ok(OP_KILL, seq);
        } else {
            tx_send_err(op, seq, (int32_t)err, "quit AE failed");
        }
        break;
    }

    case OP_SELECT: {
        ProcessSerialNumber psn;
        OSErr               err;

        if (len < 8) {
            tx_send_err(op, seq, ERR_BAD_FRAME, "short select frame");
            return;
        }
        psn.highLongOfPSN = rd_u32(payload + 0);
        psn.lowLongOfPSN  = rd_u32(payload + 4);
        if (psn.highLongOfPSN == 0 && psn.lowLongOfPSN == 0) {
            if (len >= 12 && rd_u32(payload + 8) != 0) {
                if (!find_psn_by_sig((OSType)rd_u32(payload + 8), &psn)) {
                    tx_send_err(op, seq, procNotFound, "process not found");
                    return;
                }
            } else if (len >= 13 && payload[12] > 0 && (uint32_t)(13 + payload[12]) <= len) {
                if (!find_psn_by_name(payload + 13, payload[12], &psn)) {
                    tx_send_err(op, seq, procNotFound, "process not found");
                    return;
                }
            } else {
                tx_send_err(op, seq, ERR_BAD_FRAME, "missing target");
                return;
            }
        }
        err = SetFrontProcess(&psn);
        if (err == noErr) {
            uint8_t out[8];
            wr_u32(out + 0, psn.highLongOfPSN);
            wr_u32(out + 4, psn.lowLongOfPSN);
            tx_send_frame(OP_SELECT, FLAG_RESP, seq, out, 8);
        } else {
            tx_send_err(op, seq, (int32_t)err, "SetFrontProcess failed");
        }
        break;
    }

    case OP_FORCEQUIT: {
        ProcessSerialNumber psn;
        OSErr               err;

        if (gFq.stage != FQ_IDLE) {
            tx_send_err(op, seq, ERR_BUSY, "forcequit busy");
            return;
        }
        if (len < 8) {
            tx_send_err(op, seq, ERR_BAD_FRAME, "short forcequit frame");
            return;
        }
        psn.highLongOfPSN = rd_u32(payload + 0);
        psn.lowLongOfPSN  = rd_u32(payload + 4);
        if (psn.highLongOfPSN == 0 && psn.lowLongOfPSN == 0) {
            if (len >= 12 && rd_u32(payload + 8) != 0) {
                if (!find_psn_by_sig((OSType)rd_u32(payload + 8), &psn)) {
                    tx_send_err(op, seq, procNotFound, "process not found");
                    return;
                }
            } else if (len >= 13 && payload[12] > 0 && (uint32_t)(13 + payload[12]) <= len) {
                if (!find_psn_by_name(payload + 13, payload[12], &psn)) {
                    tx_send_err(op, seq, procNotFound, "process not found");
                    return;
                }
            } else {
                tx_send_err(op, seq, ERR_BAD_FRAME, "missing target");
                return;
            }
        }
        err = SetFrontProcess(&psn);
        if (err != noErr) {
            tx_send_err(op, seq, (int32_t)err, "SetFrontProcess failed");
            return;
        }
        gFq.stage    = FQ_SEND_CHORD;
        gFq.seq      = seq;
        gFq.nextTick = (uint32_t)TickCount() + 10; /* ~166 ms for front switch */
        break;
    }

    default:
        tx_send_err(op, seq, ERR_UNKNOWN_OP, "unknown proc op");
        break;
    }
}
