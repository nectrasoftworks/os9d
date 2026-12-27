/*
 * os9d - Zero-copy streaming screen capture (full screen or arbitrary rect)
 *
 * Hardened against display-mode changes and heap compaction:
 *   - Never caches raw baseAddr or unlocked CTabHandle across WaitNextEvent.
 *   - Re-validates main GDevice PixMap bounds/depth/rowBytes before every chunk.
 *   - Bounds-checks every scanline offset before memcpy.
 *   - Streams directly into tx_payload_buf() (gTxBuf + 8) with 0 extra BSS.
 */

#include "handlers.h"
#include "proto.h"
#include "config.h"

#include <Quickdraw.h>
#include <string.h>

typedef struct {
    Boolean  active;
    Boolean  sentHeader;
    uint16_t seq;
    uint16_t x;
    uint16_t y;
    uint16_t w;
    uint16_t h;
    uint16_t bpp;
    uint16_t origScrW;
    uint16_t origScrH;
    uint16_t rowCopyBytes;
    uint16_t curRow;
} ShotState;

static ShotState gShot;

void screen_reset(void)
{
    gShot.active     = false;
    gShot.sentHeader = false;
}

static Boolean get_screen_pm(PixMapHandle *outPM, uint16_t *outW, uint16_t *outH,
                             uint16_t *outBpp, uint32_t *outRowBytes)
{
    GDHandle     gd = GetMainDevice();
    PixMapHandle pm;
    Rect         b;

    if (gd == NULL || *gd == NULL) {
        return false;
    }
    pm = (**gd).gdPMap;
    if (pm == NULL || *pm == NULL || (**pm).baseAddr == NULL) {
        return false;
    }
    b = (**pm).bounds;
    if (b.right <= b.left || b.bottom <= b.top) {
        return false;
    }
    *outPM       = pm;
    *outW        = (uint16_t)(b.right - b.left);
    *outH        = (uint16_t)(b.bottom - b.top);
    *outBpp      = (uint16_t)(**pm).pixelSize;
    *outRowBytes = (uint32_t)((**pm).rowBytes & 0x3FFFu);
    return (*outRowBytes > 0 && *outBpp > 0);
}

Boolean screen_poll(void)
{
    PixMapHandle   pm;
    uint16_t       scrW, scrH, bpp;
    uint32_t       srcRowBytes;
    const uint8_t *baseAddr;
    uint8_t       *dst;
    uint32_t       pos = 0;

    if (!gShot.active || tx_is_busy()) {
        return false;
    }

    if (!get_screen_pm(&pm, &scrW, &scrH, &bpp, &srcRowBytes) ||
        scrW != gShot.origScrW || scrH != gShot.origScrH || bpp != gShot.bpp) {
        gShot.active = false;
        tx_send_err(OP_SCREENSHOT, gShot.seq, ERR_BAD_FRAME, "display mode changed");
        return true;
    }

    dst = tx_payload_buf();

    /* First frame: 12-byte header + optional CLUT (read synchronously right here) */
    if (!gShot.sentHeader) {
        CTabHandle clut      = (**pm).pmTable;
        uint16_t   clutCount = 0;
        uint16_t   hdrFlags  = 0;

        if (gShot.bpp <= 8 && clut != NULL && *clut != NULL) {
            short i;
            short maxIdx = (**clut).ctSize;
            if (maxIdx >= 0) {
                clutCount = (uint16_t)(maxIdx + 1);
                if (clutCount > 256) clutCount = 256;
                if ((uint32_t)(12 + clutCount * 6) <= OS9D_MAX_PAYLOAD) {
                    hdrFlags = 1;
                    for (i = 0; i < (short)clutCount; i++) {
                        RGBColor rgb = (**clut).ctTable[i].rgb;
                        uint32_t off = (uint32_t)(12 + i * 6);
                        wr_u16(dst + off + 0, rgb.red);
                        wr_u16(dst + off + 2, rgb.green);
                        wr_u16(dst + off + 4, rgb.blue);
                    }
                    pos = (uint32_t)(12 + clutCount * 6);
                } else {
                    clutCount = 0;
                }
            }
        }
        if (pos == 0) {
            pos = 12;
        }

        wr_u16(dst + 0,  gShot.w);
        wr_u16(dst + 2,  gShot.h);
        wr_u16(dst + 4,  gShot.rowCopyBytes);
        wr_u16(dst + 6,  gShot.bpp);
        wr_u16(dst + 8,  hdrFlags);
        wr_u16(dst + 10, clutCount);

        gShot.sentHeader = true;
        tx_commit(OP_SCREENSHOT, FLAG_RESP | FLAG_MORE, gShot.seq, pos);
        return true;
    }

    /* Fresh baseAddr read on every chunk (never stale across yields) */
    baseAddr = (const uint8_t *)(**pm).baseAddr;

    while (gShot.curRow < gShot.h &&
           (pos + gShot.rowCopyBytes) <= OS9D_MAX_PAYLOAD) {
        uint32_t rowIdx = (uint32_t)gShot.y + gShot.curRow;
        uint32_t colOff = ((uint32_t)gShot.x * gShot.bpp) / 8u;
        if (rowIdx >= scrH || colOff + gShot.rowCopyBytes > srcRowBytes) {
            gShot.active = false;
            tx_send_err(OP_SCREENSHOT, gShot.seq, ERR_BAD_FRAME, "scanline out of bounds");
            return true;
        }
        memcpy(dst + pos, baseAddr + rowIdx * srcRowBytes + colOff, gShot.rowCopyBytes);
        pos += gShot.rowCopyBytes;
        gShot.curRow++;
    }

    if (gShot.curRow >= gShot.h) {
        gShot.active = false;
        tx_commit(OP_SCREENSHOT, FLAG_RESP | FLAG_EOF, gShot.seq, pos);
    } else {
        tx_commit(OP_SCREENSHOT, FLAG_RESP | FLAG_MORE, gShot.seq, pos);
    }
    return true;
}

void handle_screen(uint8_t op, uint8_t flags, uint16_t seq,
                   const uint8_t *payload, uint32_t len)
{
    PixMapHandle pm;
    uint16_t     reqX = 0, reqY = 0, reqW = 0, reqH = 0;
    uint16_t     scrW, scrH, bpp, copyBytes;
    uint32_t     rowBytes;

    (void)flags;

    if (op != OP_SCREENSHOT) {
        tx_send_err(op, seq, ERR_UNKNOWN_OP, "unknown screen op");
        return;
    }
    if (gShot.active) {
        tx_send_err(op, seq, ERR_BUSY, "screenshot busy");
        return;
    }
    if (len >= 8) {
        reqX = rd_u16(payload + 0);
        reqY = rd_u16(payload + 2);
        reqW = rd_u16(payload + 4);
        reqH = rd_u16(payload + 6);
    }

    if (!get_screen_pm(&pm, &scrW, &scrH, &bpp, &rowBytes)) {
        tx_send_err(op, seq, ERR_BAD_FRAME, "no main screen PixMap");
        return;
    }

    if (reqW == 0 || reqH == 0) {
        reqX = 0;
        reqY = 0;
        reqW = scrW;
        reqH = scrH;
    } else {
        if (reqX >= scrW || reqY >= scrH) {
            tx_send_err(op, seq, ERR_BAD_FRAME, "rect out of bounds");
            return;
        }
        if ((uint32_t)reqX + reqW > scrW) reqW = (uint16_t)(scrW - reqX);
        if ((uint32_t)reqY + reqH > scrH) reqH = (uint16_t)(scrH - reqY);
    }

    copyBytes = (uint16_t)(((uint32_t)reqW * bpp + 7u) / 8u);
    if (copyBytes == 0 || copyBytes > OS9D_MAX_PAYLOAD || copyBytes > rowBytes) {
        tx_send_err(op, seq, ERR_TOO_LARGE, "scanline too wide");
        return;
    }

    gShot.active       = true;
    gShot.sentHeader   = false;
    gShot.seq          = seq;
    gShot.x            = reqX;
    gShot.y            = reqY;
    gShot.w            = reqW;
    gShot.h            = reqH;
    gShot.bpp          = bpp;
    gShot.origScrW     = scrW;
    gShot.origScrH     = scrH;
    gShot.rowCopyBytes = copyBytes;
    gShot.curRow       = 0;
}
