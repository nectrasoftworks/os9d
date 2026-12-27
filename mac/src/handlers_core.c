/*
 * os9d - Core handlers: PING, INFO, REBOOT, SHUTDOWN
 */

#include "handlers.h"
#include "proto.h"
#include "config.h"

#include <AppleEvents.h>
#include <Events.h>
#include <Files.h>
#include <Gestalt.h>
#include <Memory.h>
#include <Processes.h>
#include <string.h>

extern uint32_t gStartTick;
extern FSSpec   gAppSpec;
extern Boolean  gHaveAppSpec;
extern void     request_self_update(const FSSpec *newSpec);

static OSErr send_finder_event(AEEventID evtID)
{
    OSType       finderSig = 'MACS';
    AEAddressDesc target;
    AppleEvent   event, reply;
    OSErr        err;

    err = AECreateDesc(typeApplSignature, &finderSig, sizeof(finderSig), &target);
    if (err != noErr) {
        return err;
    }

    err = AECreateAppleEvent(kCoreEventClass, evtID, &target,
                             kAutoGenerateReturnID, kAnyTransactionID, &event);
    AEDisposeDesc(&target);
    if (err != noErr) {
        return err;
    }

    /* kAENoReply: never block waiting on Finder dialogs */
    err = AESend(&event, &reply, kAENoReply | kAECanSwitchLayer,
                 kAENormalPriority, kNoTimeOut, NULL, NULL);
    AEDisposeDesc(&event);
    return err;
}

void handle_core(uint8_t op, uint8_t flags, uint16_t seq,
                 const uint8_t *payload, uint32_t len)
{
    (void)flags;

    switch (op) {
    case OP_PING:
        tx_send_frame(OP_PING, FLAG_RESP, seq, payload, len);
        break;

    case OP_INFO: {
        uint8_t  out[64];
        long     sysVer = 0, ramTotal = 0, machVal = 0;
        uint32_t ramFree = (uint32_t)FreeMem();
        uint32_t uptimeS = ((uint32_t)TickCount() - gStartTick) / 60;
        const char *machStr = "PowerPC Mac";
        uint8_t  mlen = 11;

        (void)Gestalt(gestaltSystemVersion, &sysVer);
        (void)Gestalt(gestaltPhysicalRAMSize, &ramTotal);
        if (Gestalt(gestaltMachineType, &machVal) == noErr) {
            if (machVal == 510) {
                machStr = "PowerMac G3/G4";
                mlen = 14;
            }
        }

        wr_u32(out + 0,  OS9D_PROTO_VER);
        wr_u32(out + 4,  (uint32_t)sysVer);
        wr_u32(out + 8,  ramFree);
        wr_u32(out + 12, (uint32_t)ramTotal);
        wr_u32(out + 16, uptimeS);
        wr_u16(out + 20, OS9D_MAX_PAYLOAD);
        wr_u16(out + 22, 0);
        out[24] = mlen;
        memcpy(out + 25, machStr, mlen);

        tx_send_frame(OP_INFO, FLAG_RESP, seq, out, (uint32_t)(25 + mlen));
        break;
    }

    case OP_REBOOT: {
        OSErr err = send_finder_event('rest');
        if (err == noErr) {
            tx_send_ok(OP_REBOOT, seq);
        } else {
            tx_send_err(OP_REBOOT, seq, (int32_t)err, "restart AE failed");
        }
        break;
    }

    case OP_SHUTDOWN: {
        OSErr err = send_finder_event('shut');
        if (err == noErr) {
            tx_send_ok(OP_SHUTDOWN, seq);
        } else {
            tx_send_err(OP_SHUTDOWN, seq, (int32_t)err, "shutdown AE failed");
        }
        break;
    }

    case OP_SELF_UPDATE: {
        Str255     newName;
        FSSpec     newSpec, oldSpec, origSpec;
        CInfoPBRec pb;
        OSErr      err;

        if (!gHaveAppSpec) {
            tx_send_err(op, seq, ERR_BAD_FRAME, "no app spec");
            return;
        }
        if (len < 2 || (uint32_t)(1 + payload[0]) > len || payload[0] == 0) {
            tx_send_err(op, seq, ERR_BAD_FRAME, "bad update filename");
            return;
        }
        newName[0] = payload[0];
        memcpy(&newName[1], payload + 1, payload[0]);

        err = FSMakeFSSpec(gAppSpec.vRefNum, gAppSpec.parID, newName, &newSpec);
        if (err != noErr) {
            tx_send_err(op, seq, (int32_t)err, "new binary not found");
            return;
        }

        /* Sanity check: must be a file with non-empty data & resource forks */
        memset(&pb, 0, sizeof(pb));
        pb.hFileInfo.ioNamePtr = newSpec.name;
        pb.hFileInfo.ioVRefNum = newSpec.vRefNum;
        pb.hFileInfo.ioDirID   = newSpec.parID;
        err = PBGetCatInfoSync(&pb);
        if (err != noErr || (pb.hFileInfo.ioFlAttrib & ioDirMask) != 0 ||
            pb.hFileInfo.ioFlLgLen < 1024 || pb.hFileInfo.ioFlRLgLen < 64) {
            tx_send_err(op, seq, ERR_BAD_FRAME, "invalid update binary");
            return;
        }

        /* Remove any stale os9d.old from a prior update */
        if (FSMakeFSSpec(gAppSpec.vRefNum, gAppSpec.parID,
                         (ConstStr255Param)"\pos9d.old", &oldSpec) == noErr) {
            (void)FSpDelete(&oldSpec);
        }

        origSpec = gAppSpec;
        err = FSpRename(&origSpec, (ConstStr255Param)"\pos9d.old");
        if (err != noErr) {
            tx_send_err(op, seq, (int32_t)err, "rename to .old failed");
            return;
        }

        err = FSpRename(&newSpec, origSpec.name);
        if (err != noErr) {
            /* Roll back immediately so the folder always has a runnable app */
            FSSpec movedOld = origSpec;
            memcpy(movedOld.name, "\pos9d.old", 9);
            (void)FSpRename(&movedOld, origSpec.name);
            tx_send_err(op, seq, (int32_t)err, "rename new failed");
            return;
        }

        tx_send_ok(OP_SELF_UPDATE, seq);
        request_self_update(&origSpec);
        break;
    }

    default:
        tx_send_err(op, seq, ERR_UNKNOWN_OP, "unknown core op");
        break;
    }
}
