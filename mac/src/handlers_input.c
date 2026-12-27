/*
 * os9d - Lightweight Classic Mac OS 9 mouse & keyboard event injection
 *
 * Uses low-memory globals (MTemp/RawMouse/Mouse/CrsrNew/MBState/KeyMap) plus
 * PPostEvent so modifiers work reliably on menu shortcuts without blocking the
 * cooperative event loop.
 */

#include "handlers.h"
#include "proto.h"

#include <Events.h>
#include <OSUtils.h>
#include <string.h>

/* Classic Mac OS 9 low-memory globals */
#define LM_MBState   (*(volatile signed char *)0x0172L)
#define LM_KeyMap    ((volatile unsigned char *)0x0174L)
#define LM_MTemp     (*(volatile Point *)0x0828L)
#define LM_RawMouse  (*(volatile Point *)0x082CL)
#define LM_Mouse     (*(volatile Point *)0x0830L)
#define LM_CrsrNew   (*(volatile signed char *)0x08CEL)

/* Virtual key codes for modifiers */
#define VK_CMD       0x37
#define VK_SHIFT     0x38
#define VK_OPT       0x3A
#define VK_CTRL      0x3B

#define TYPE_BUF_MAX 256

typedef struct {
    Boolean  active;
    uint16_t seq;
    uint16_t len;
    uint16_t pos;
    uint8_t  buf[TYPE_BUF_MAX];
    uint32_t nextTick;
} TypeState;

static TypeState gType;
static Boolean   gModHeld = false;
static uint8_t   gModMask = 0;
static uint32_t  gModReleaseTick = 0;

static void set_key_bit(uint8_t vk, Boolean down)
{
    uint8_t byteIdx = (uint8_t)(vk >> 3);
    uint8_t bitMask = (uint8_t)(1u << (vk & 7));
    if (byteIdx >= 16) {
        return;
    }
    if (down) {
        LM_KeyMap[byteIdx] |= bitMask;
    } else {
        LM_KeyMap[byteIdx] &= (uint8_t)(~bitMask);
    }
}

static short mods_to_os(uint8_t m)
{
    short out = 0;
    if (m & MOD_CMD)   out |= cmdKey;
    if (m & MOD_SHIFT) out |= shiftKey;
    if (m & MOD_OPT)   out |= optionKey;
    if (m & MOD_CTRL)  out |= controlKey;
    return out;
}

static void apply_mods(uint8_t m, Boolean down)
{
    if (m & MOD_CMD)   set_key_bit(VK_CMD, down);
    if (m & MOD_SHIFT) set_key_bit(VK_SHIFT, down);
    if (m & MOD_OPT)   set_key_bit(VK_OPT, down);
    if (m & MOD_CTRL)  set_key_bit(VK_CTRL, down);
}

static void release_mods(void)
{
    if (gModHeld) {
        apply_mods(gModMask, false);
        gModHeld = false;
        gModMask = 0;
    }
}

static void set_cursor(short x, short y)
{
    Point p;
    p.h = x;
    p.v = y;
    LM_MTemp    = p;
    LM_RawMouse = p;
    LM_Mouse    = p;
    LM_CrsrNew  = 1;
}

static OSErr post_with_mods(short what, long msg, uint8_t mods)
{
    EvQElPtr qEl = NULL;
    OSErr    err = PPostEvent(what, msg, &qEl);
    if (err == noErr && qEl != NULL && mods != 0) {
        qEl->evtQModifiers |= mods_to_os(mods);
    }
    return err;
}

void input_reset(void)
{
    release_mods();
    gType.active = false;
    gType.len = 0;
    gType.pos = 0;
    LM_MBState = (signed char)-128;
}

Boolean input_poll(void)
{
    uint32_t now = (uint32_t)TickCount();

    /* Release held modifier bits after 6 ticks (~100 ms) so front app reads them */
    if (gModHeld && (int32_t)(now - gModReleaseTick) >= 0) {
        release_mods();
        return true;
    }

    if (gType.active && (int32_t)(now - gType.nextTick) >= 0) {
        if (gType.pos < gType.len) {
            uint8_t ch = gType.buf[gType.pos];
            long    msg = (long)ch;
            OSErr   err;
            if (ch == '\n') {
                msg = '\r';
            }
            err = PPostEvent(keyDown, msg, NULL);
            if (err == noErr) {
                (void)PPostEvent(keyUp, msg, NULL);
                gType.pos++;
                gType.nextTick = now + 1;
            } else {
                /* Queue momentarily full: back off 2 ticks without dropping bytes */
                gType.nextTick = now + 2;
            }
            if (gType.pos >= gType.len && !tx_is_busy()) {
                tx_send_ok(OP_TYPE, gType.seq);
                gType.active = false;
            }
            return true;
        }
        if (!tx_is_busy()) {
            tx_send_ok(OP_TYPE, gType.seq);
            gType.active = false;
            return true;
        }
    }

    return false;
}

void input_trigger_key(uint8_t vk, uint8_t ch, uint8_t mods)
{
    long msg = ((long)vk << 8) | (long)ch;
    if (mods != 0) {
        release_mods();
        apply_mods(mods, true);
        gModHeld = true;
        gModMask = mods;
        gModReleaseTick = (uint32_t)TickCount() + 6;
    }
    if (post_with_mods(keyDown, msg, mods) == noErr) {
        (void)post_with_mods(keyUp, msg, mods);
    }
}

void input_trigger_click(short x, short y)
{
    release_mods();
    set_cursor(x, y);
    LM_MBState = 0;
    (void)post_with_mods(mouseDown, 0, 0);
    LM_MBState = (signed char)-128;
    (void)post_with_mods(mouseUp, 0, 0);
}

void handle_input(uint8_t op, uint8_t flags, uint16_t seq,
                  const uint8_t *payload, uint32_t len)
{
    (void)flags;

    switch (op) {
    case OP_MOVE: {
        short x, y;
        if (len < 4) {
            tx_send_err(op, seq, ERR_BAD_FRAME, "short move");
            return;
        }
        x = (short)rd_u16(payload + 0);
        y = (short)rd_u16(payload + 2);
        set_cursor(x, y);
        tx_send_ok(OP_MOVE, seq);
        break;
    }

    case OP_CLICK: {
        short   x, y;
        uint8_t count, mods, i;
        OSErr   err = noErr;

        if (len < 6) {
            tx_send_err(op, seq, ERR_BAD_FRAME, "short click");
            return;
        }
        x     = (short)rd_u16(payload + 0);
        y     = (short)rd_u16(payload + 2);
        count = payload[4];
        mods  = payload[5];
        if (count == 0) count = 1;
        if (count > 3)  count = 3;

        set_cursor(x, y);
        if (mods != 0) {
            release_mods();
            apply_mods(mods, true);
            gModHeld = true;
            gModMask = mods;
            gModReleaseTick = (uint32_t)TickCount() + 6;
        }
        for (i = 0; i < count; i++) {
            LM_MBState = 0;
            err = post_with_mods(mouseDown, 0, mods);
            if (err != noErr) break;
            LM_MBState = (signed char)-128;
            err = post_with_mods(mouseUp, 0, mods);
            if (err != noErr) break;
        }
        if (err == noErr) {
            tx_send_ok(OP_CLICK, seq);
        } else {
            LM_MBState = (signed char)-128;
            tx_send_err(OP_CLICK, seq, (int32_t)err, "PostEvent click failed");
        }
        break;
    }

    case OP_KEY: {
        uint8_t vk, ch, mods;
        long    msg;
        OSErr   err;

        if (len < 4) {
            tx_send_err(op, seq, ERR_BAD_FRAME, "short key");
            return;
        }
        vk   = payload[0];
        ch   = payload[1];
        mods = payload[2];
        msg  = ((long)vk << 8) | (long)ch;

        if (mods != 0) {
            release_mods();
            apply_mods(mods, true);
            gModHeld = true;
            gModMask = mods;
            gModReleaseTick = (uint32_t)TickCount() + 6;
        }
        err = post_with_mods(keyDown, msg, mods);
        if (err == noErr) {
            (void)post_with_mods(keyUp, msg, mods);
            tx_send_ok(OP_KEY, seq);
        } else {
            tx_send_err(OP_KEY, seq, (int32_t)err, "PostEvent key failed");
        }
        break;
    }

    case OP_TYPE: {
        uint16_t tlen;
        if (gType.active) {
            tx_send_err(op, seq, ERR_BUSY, "type busy");
            return;
        }
        if (len < 2) {
            tx_send_err(op, seq, ERR_BAD_FRAME, "short type");
            return;
        }
        tlen = rd_u16(payload + 0);
        if (tlen > TYPE_BUF_MAX || (uint32_t)(2 + tlen) > len) {
            tx_send_err(op, seq, ERR_BAD_FRAME, "bad type length");
            return;
        }
        if (tlen == 0) {
            tx_send_ok(OP_TYPE, seq);
            return;
        }
        memcpy(gType.buf, payload + 2, tlen);
        gType.len      = tlen;
        gType.pos      = 0;
        gType.seq      = seq;
        gType.nextTick = (uint32_t)TickCount();
        gType.active   = true;
        break;
    }

    default:
        tx_send_err(op, seq, ERR_UNKNOWN_OP, "unknown input op");
        break;
    }
}
