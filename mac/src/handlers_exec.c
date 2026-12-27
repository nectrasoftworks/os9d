/*
 * os9d - Async ToolServer ('MPSX') command execution via Apple Events
 *
 * Uses kAEQueueReply instead of kAEWaitReply so a hung ToolServer or modal
 * dialog can NEVER deadlock the daemon loop. Pending replies are matched by
 * returnID in the 'aevt'/'ansr' handler with a strict tick deadline.
 */

#include "handlers.h"
#include "proto.h"
#include "config.h"

#include <AppleEvents.h>
#include <Events.h>
#include <Processes.h>
#include <string.h>

#define kToolServerCreator 'MPSX'

typedef struct {
    Boolean  active;
    Boolean  ready;
    Boolean  forShell;
    uint16_t seq;
    long     returnID;
    uint32_t deadlineTick;
    int32_t  status;
    uint32_t outLen;
    uint32_t errLen;
} ExecSlot;

typedef struct {
    Boolean  active;
    Boolean  ready;
    Boolean  ok;
    uint16_t seq;
    long     returnID;
    uint32_t deadlineTick;
    int16_t  x, y, w, h;
} BoundsSlot;

static ExecSlot   gSlots[OS9D_MAX_EXEC_SLOTS];
static BoundsSlot gBounds;
static uint8_t    gExecReplyBuf[16384];
static Boolean    gExecBufBusy = false;
static Boolean    gAEInstalled = false;

static Boolean find_toolserver(ProcessSerialNumber *out)
{
    ProcessSerialNumber psn;
    ProcessInfoRec      info;

    psn.highLongOfPSN = 0;
    psn.lowLongOfPSN  = kNoProcess;
    while (GetNextProcess(&psn) == noErr) {
        memset(&info, 0, sizeof(info));
        info.processInfoLength = sizeof(info);
        if (GetProcessInformation(&psn, &info) == noErr &&
            info.processSignature == kToolServerCreator) {
            *out = psn;
            return true;
        }
    }
    return false;
}

static pascal OSErr handle_ae_answer(const AppleEvent *event, AppleEvent *reply, long refcon)
{
    DescType    actualType;
    Size        actualSize;
    long        retID = 0;
    int         i, slot = -1;
    long        status = 0;
    Size        outGot = 0, errGot = 0;
    uint32_t    avail;

    (void)reply;
    (void)refcon;

    if (AEGetAttributePtr(event, keyReturnIDAttr, typeLongInteger,
                          &actualType, &retID, sizeof(retID), &actualSize) != noErr) {
        return noErr;
    }

    /* Check pending OP_WINBOUNDS query first */
    if (gBounds.active && !gBounds.ready && gBounds.returnID == retID) {
        Rect  r;
        OSErr e = AEGetParamPtr(event, keyDirectObject, typeQDRectangle,
                                &actualType, &r, sizeof(r), &actualSize);
        if (e == noErr && actualSize >= (Size)sizeof(r) &&
            r.right > r.left && r.bottom > r.top) {
            gBounds.x  = r.left;
            gBounds.y  = r.top;
            gBounds.w  = (int16_t)(r.right - r.left);
            gBounds.h  = (int16_t)(r.bottom - r.top);
            gBounds.ok = true;
        } else {
            gBounds.ok = false;
        }
        gBounds.ready = true;
        return noErr;
    }

    for (i = 0; i < OS9D_MAX_EXEC_SLOTS; i++) {
        if (gSlots[i].active && !gSlots[i].ready && gSlots[i].returnID == retID) {
            slot = i;
            break;
        }
    }
    if (slot < 0) {
        return noErr;
    }

    /* Guard shared static reply buffer if a prior EXEC reply is still queued */
    if (gExecBufBusy) {
        gSlots[slot].status = (int32_t)ERR_BUSY;
        gSlots[slot].outLen = 0;
        gSlots[slot].errLen = 0;
        gSlots[slot].ready  = true;
        return noErr;
    }

    /* Extract optional status, stdout, stderr into static buffer */
    (void)AEGetParamPtr(event, 'stat', typeLongInteger,
                        &actualType, &status, sizeof(status), &actualSize);

    avail = sizeof(gExecReplyBuf) - 12;
    if (AEGetParamPtr(event, keyDirectObject, typeChar, &actualType,
                      gExecReplyBuf + 12, (Size)avail, &outGot) != noErr) {
        outGot = 0;
    }
    if ((uint32_t)outGot > avail) {
        outGot = (Size)avail;
    }

    if (avail > (uint32_t)outGot) {
        if (AEGetParamPtr(event, 'diag', typeChar, &actualType,
                          gExecReplyBuf + 12 + outGot,
                          (Size)(avail - (uint32_t)outGot), &errGot) != noErr) {
            errGot = 0;
        }
        if ((uint32_t)errGot > avail - (uint32_t)outGot) {
            errGot = (Size)(avail - (uint32_t)outGot);
        }
    }

    gSlots[slot].status = (int32_t)status;
    gSlots[slot].outLen = (uint32_t)outGot;
    gSlots[slot].errLen = (uint32_t)errGot;
    gSlots[slot].ready  = true;
    gExecBufBusy        = true;
    return noErr;
}

void exec_init(void)
{
    if (!gAEInstalled) {
        (void)AEInstallEventHandler(kCoreEventClass, kAEAnswer,
                                    NewAEEventHandlerUPP(handle_ae_answer),
                                    0, false);
        gAEInstalled = true;
    }
    memset(gSlots, 0, sizeof(gSlots));
}

void exec_reset(void)
{
    memset(gSlots, 0, sizeof(gSlots));
    memset(&gBounds, 0, sizeof(gBounds));
    gExecBufBusy = false;
}

Boolean exec_poll(void)
{
    int      i;
    uint32_t now = (uint32_t)TickCount();

    if (tx_is_busy()) {
        return false;
    }

    if (gBounds.active) {
        if (gBounds.ready) {
            uint16_t seq = gBounds.seq;
            Boolean  ok  = gBounds.ok;
            gBounds.active = false;
            gBounds.ready  = false;
            if (ok) {
                uint8_t *out = tx_payload_buf();
                wr_u16(out + 0, (uint16_t)gBounds.x);
                wr_u16(out + 2, (uint16_t)gBounds.y);
                wr_u16(out + 4, (uint16_t)gBounds.w);
                wr_u16(out + 6, (uint16_t)gBounds.h);
                tx_commit(OP_WINBOUNDS, FLAG_RESP, seq, 8);
            } else {
                tx_send_err(OP_WINBOUNDS, seq, ERR_BAD_FRAME, "app has no scriptable window bounds");
            }
            return true;
        }
        if ((int32_t)(now - gBounds.deadlineTick) >= 0) {
            uint16_t seq = gBounds.seq;
            gBounds.active = false;
            tx_send_err(OP_WINBOUNDS, seq, ERR_TIMEOUT, "window bounds reply timeout");
            return true;
        }
    }

    for (i = 0; i < OS9D_MAX_EXEC_SLOTS; i++) {
        if (!gSlots[i].active) {
            continue;
        }
        if (gSlots[i].ready) {
            if (gSlots[i].forShell) {
                int32_t  st = gSlots[i].status;
                uint32_t ol = gSlots[i].outLen;
                uint32_t el = gSlots[i].errLen;
                gSlots[i].active   = false;
                gSlots[i].ready    = false;
                gSlots[i].forShell = false;
                gExecBufBusy       = false;
                shell_on_exec_done(st, gExecReplyBuf + 12, ol,
                                   gExecReplyBuf + 12 + ol, el, NULL);
                return true;
            }
            wr_u32(gExecReplyBuf + 0, (uint32_t)gSlots[i].status);
            wr_u32(gExecReplyBuf + 4, gSlots[i].outLen);
            wr_u32(gExecReplyBuf + 8, gSlots[i].errLen);
            tx_send_frame(OP_EXEC, FLAG_RESP | FLAG_EOF, gSlots[i].seq,
                          gExecReplyBuf, 12 + gSlots[i].outLen + gSlots[i].errLen);
            gSlots[i].active = false;
            gSlots[i].ready  = false;
            gExecBufBusy     = false;
            return true;
        }
        if ((int32_t)(now - gSlots[i].deadlineTick) >= 0) {
            uint16_t seq      = gSlots[i].seq;
            Boolean  forShell = gSlots[i].forShell;
            gSlots[i].active   = false;
            gSlots[i].forShell = false;
            if (forShell) {
                shell_on_exec_done(ERR_TIMEOUT, NULL, 0, NULL, 0,
                                   "ToolServer reply timeout");
            } else {
                tx_send_err(OP_EXEC, seq, ERR_TIMEOUT, "ToolServer reply timeout");
            }
            return true;
        }
    }
    return false;
}

static int32_t exec_submit_internal(const uint8_t *cmd, uint16_t cmdLen,
                                    uint16_t timeoutS, uint16_t seq,
                                    Boolean forShell)
{
    ProcessSerialNumber tsPSN;
    AEAddressDesc       target;
    AppleEvent          event, reply;
    int                 i, slot = -1;
    long                retID = 0;
    DescType            actualType;
    Size                actualSize;
    OSErr               err;

    if (cmdLen == 0) {
        return ERR_BAD_FRAME;
    }
    if (timeoutS == 0) {
        timeoutS = OS9D_DEFAULT_EXEC_TO;
    }

    for (i = 0; i < OS9D_MAX_EXEC_SLOTS; i++) {
        if (!gSlots[i].active) {
            slot = i;
            break;
        }
    }
    if (slot < 0) {
        return ERR_BUSY;
    }

    if (!find_toolserver(&tsPSN)) {
        return ERR_NO_TOOLSERVER;
    }

    err = AECreateDesc(typeProcessSerialNumber, &tsPSN, sizeof(tsPSN), &target);
    if (err != noErr) {
        return (int32_t)err;
    }

    err = AECreateAppleEvent('misc', 'dosc', &target,
                             kAutoGenerateReturnID, kAnyTransactionID, &event);
    AEDisposeDesc(&target);
    if (err != noErr) {
        return (int32_t)err;
    }

    err = AEPutParamPtr(&event, keyDirectObject, typeChar,
                        cmd, (Size)cmdLen);
    if (err != noErr) {
        AEDisposeDesc(&event);
        return (int32_t)err;
    }

    (void)AEGetAttributePtr(&event, keyReturnIDAttr, typeLongInteger,
                            &actualType, &retID, sizeof(retID), &actualSize);

    /* Critical: kAEQueueReply — return immediately to the event loop! */
    err = AESend(&event, &reply, kAEQueueReply | kAECanSwitchLayer,
                 kAENormalPriority, (long)timeoutS * 60, NULL, NULL);
    AEDisposeDesc(&event);
    if (err != noErr) {
        return (int32_t)err;
    }

    gSlots[slot].active       = true;
    gSlots[slot].ready        = false;
    gSlots[slot].forShell     = forShell;
    gSlots[slot].seq          = seq;
    gSlots[slot].returnID     = retID;
    gSlots[slot].deadlineTick = (uint32_t)TickCount() + ((uint32_t)timeoutS * 60);
    gSlots[slot].status       = 0;
    gSlots[slot].outLen       = 0;
    gSlots[slot].errLen       = 0;
    return 0;
}

int32_t exec_submit_shell(const uint8_t *cmd, uint16_t cmdLen, uint16_t timeoutS)
{
    return exec_submit_internal(cmd, cmdLen, timeoutS, 0, true);
}

void handle_exec(uint8_t op, uint8_t flags, uint16_t seq,
                 const uint8_t *payload, uint32_t len)
{
    uint16_t timeoutS, cmdLen;
    int32_t  rc;

    (void)flags;

    if (op != OP_EXEC || len < 4) {
        tx_send_err(op, seq, ERR_BAD_FRAME, "bad exec frame");
        return;
    }

    timeoutS = rd_u16(payload + 0);
    cmdLen   = rd_u16(payload + 2);
    if ((uint32_t)(4 + cmdLen) > len || cmdLen == 0) {
        tx_send_err(op, seq, ERR_BAD_FRAME, "bad exec cmd len");
        return;
    }

    rc = exec_submit_internal(payload + 4, cmdLen, timeoutS, seq, false);
    if (rc != 0) {
        const char *msg = "exec failed";
        if (rc == ERR_BUSY)          msg = "exec slots full";
        if (rc == ERR_NO_TOOLSERVER) msg = "ToolServer (MPSX) not running";
        tx_send_err(op, seq, rc, msg);
    }
}

void exec_handle_winbounds(uint8_t op, uint8_t flags, uint16_t seq,
                           const uint8_t *payload, uint32_t len)
{
    ProcessSerialNumber psn;
    AEAddressDesc       target;
    AppleEvent          event, reply;
    AEDesc              nullDesc, idxDesc, winObj, propDesc, propObj;
    OSType              wantWin = 'cwin';
    OSType              formIdx = 'indx';
    OSType              wantProp = 'prop';
    OSType              formProp = 'prop';
    OSType              bndCode = 'pbnd';
    long                one = 1;
    long                retID = 0;
    DescType            actualType;
    Size                actualSize;
    OSErr               err;

    (void)flags;

    if (gBounds.active) {
        tx_send_err(op, seq, ERR_BUSY, "winbounds busy");
        return;
    }
    if (!proc_resolve_psn(payload, len, &psn)) {
        tx_send_err(op, seq, procNotFound, "process not found");
        return;
    }

    /* Bring target app forward so its window is visible on screen */
    (void)SetFrontProcess(&psn);

    err = AECreateDesc(typeProcessSerialNumber, &psn, sizeof(psn), &target);
    if (err != noErr) {
        tx_send_err(op, seq, (int32_t)err, "AECreateDesc failed");
        return;
    }

    err = AECreateAppleEvent('core', 'getd', &target,
                             kAutoGenerateReturnID, kAnyTransactionID, &event);
    AEDisposeDesc(&target);
    if (err != noErr) {
        tx_send_err(op, seq, (int32_t)err, "AECreateAppleEvent failed");
        return;
    }

    /* Build object specifier: property 'pbnd' of window 1 */
    AECreateDesc(typeNull, NULL, 0, &nullDesc);
    AECreateDesc(typeLongInteger, &one, sizeof(one), &idxDesc);
    memset(&winObj, 0, sizeof(winObj));
    {
        AERecord rec;
        err = AECreateList(NULL, 0, true, &rec);
        if (err == noErr) {
            AEPutKeyPtr(&rec, 'want', typeType, &wantWin, sizeof(wantWin));
            AEPutKeyDesc(&rec, 'from', &nullDesc);
            AEPutKeyPtr(&rec, 'form', typeEnumerated, &formIdx, sizeof(formIdx));
            AEPutKeyDesc(&rec, 'seld', &idxDesc);
            err = AECoerceDesc(&rec, 'obj ', &winObj);
            AEDisposeDesc(&rec);
        }
    }
    AEDisposeDesc(&nullDesc);
    AEDisposeDesc(&idxDesc);

    memset(&propObj, 0, sizeof(propObj));
    if (err == noErr) {
        AERecord rec;
        AECreateDesc(typeType, &bndCode, sizeof(bndCode), &propDesc);
        err = AECreateList(NULL, 0, true, &rec);
        if (err == noErr) {
            AEPutKeyPtr(&rec, 'want', typeType, &wantProp, sizeof(wantProp));
            AEPutKeyDesc(&rec, 'from', &winObj);
            AEPutKeyPtr(&rec, 'form', typeEnumerated, &formProp, sizeof(formProp));
            AEPutKeyDesc(&rec, 'seld', &propDesc);
            err = AECoerceDesc(&rec, 'obj ', &propObj);
            AEDisposeDesc(&rec);
        }
        AEDisposeDesc(&propDesc);
    }
    AEDisposeDesc(&winObj);

    if (err != noErr) {
        AEDisposeDesc(&propObj);
        AEDisposeDesc(&event);
        tx_send_err(op, seq, (int32_t)err, "build obj spec failed");
        return;
    }

    (void)AEPutParamDesc(&event, keyDirectObject, &propObj);
    AEDisposeDesc(&propObj);

    (void)AEGetAttributePtr(&event, keyReturnIDAttr, typeLongInteger,
                            &actualType, &retID, sizeof(retID), &actualSize);

    err = AESend(&event, &reply, kAEQueueReply | kAECanSwitchLayer,
                 kAENormalPriority, 120, NULL, NULL);
    AEDisposeDesc(&event);
    if (err != noErr) {
        tx_send_err(op, seq, (int32_t)err, "AESend get bounds failed");
        return;
    }

    gBounds.active       = true;
    gBounds.ready        = false;
    gBounds.ok           = false;
    gBounds.seq          = seq;
    gBounds.returnID     = retID;
    gBounds.deadlineTick = (uint32_t)TickCount() + 120; /* 2 s timeout */
}
