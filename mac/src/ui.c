/*
 * os9d - Minimal zero-allocation Classic Mac status/terminal window
 *
 * Memory cost: ~400 bytes static BSS + one small 340x148 window (~4 KB QD port).
 * CPU cost: zero when idle; redraws only on state change or new command line
 * (never per 32 KB streaming chunk).
 */

#include "ui.h"
#include "proto.h"

#include <Events.h>
#include <Fonts.h>
#include <Quickdraw.h>
#include <Windows.h>
#include <string.h>

#define UI_LINES      8
#define UI_LINE_LEN   48
#define UI_WIN_W      340
#define UI_WIN_H      148

static WindowPtr gWin = NULL;
static char      gStatus[UI_LINE_LEN] = "init";
static char      gLines[UI_LINES][UI_LINE_LEN];
static int       gLineCount = 0;
static Boolean   gDirty = true;

static void copy_trunc(char *dst, const char *src, int maxLen)
{
    int i = 0;
    if (src) {
        while (src[i] && i < maxLen - 1) {
            dst[i] = src[i];
            i++;
        }
    }
    dst[i] = '\0';
}

static void c_to_p(const char *src, Str255 dst)
{
    int i = 0;
    while (src[i] && i < 255) {
        dst[i + 1] = (unsigned char)src[i];
        i++;
    }
    dst[0] = (unsigned char)i;
}

static void draw_contents(void)
{
    GrafPtr oldPort;
    Rect    r;
    Str255  ps;
    int     i;
    short   y;

    if (!gWin) {
        return;
    }

    GetPort(&oldPort);
    SetPort(gWin);

    r = gWin->portRect;
    EraseRect(&r);

    TextFont(kFontIDMonaco);
    TextSize(9);

    /* Status bar header */
    MoveTo(8, 14);
    c_to_p(gStatus, ps);
    TextFace(bold);
    DrawString(ps);
    TextFace(normal);

    MoveTo(6, 20);
    LineTo(UI_WIN_W - 6, 20);

    /* Scrolling command lines */
    y = 34;
    for (i = 0; i < gLineCount; i++) {
        MoveTo(8, y);
        c_to_p(gLines[i], ps);
        DrawString(ps);
        y += 13;
    }

    SetPort(oldPort);
    gDirty = false;
}

void ui_init(void)
{
    Rect bounds;
    SetRect(&bounds, 24, 52, 24 + UI_WIN_W, 52 + UI_WIN_H);
    gWin = NewWindow(NULL, &bounds, (ConstStr255Param)"\pos9d", true,
                     documentProc, (WindowPtr)-1L, true, 0L);
    if (gWin) {
        draw_contents();
    }
}

void ui_shutdown(void)
{
    if (gWin) {
        DisposeWindow(gWin);
        gWin = NULL;
    }
}

static void invalidate_win(void)
{
    GrafPtr oldPort;
    Rect    r;
    if (!gWin) {
        return;
    }
    gDirty = true;
    GetPort(&oldPort);
    SetPort(gWin);
    r = gWin->portRect;
    InvalRect(&r);
    SetPort(oldPort);
}

void ui_set_status(const char *status)
{
    if (strcmp(gStatus, status) == 0) {
        return;
    }
    copy_trunc(gStatus, status, UI_LINE_LEN);
    invalidate_win();
}

void ui_log(const char *line)
{
    int i;
    if (gLineCount < UI_LINES) {
        copy_trunc(gLines[gLineCount++], line, UI_LINE_LEN);
    } else {
        for (i = 1; i < UI_LINES; i++) {
            memcpy(gLines[i - 1], gLines[i], UI_LINE_LEN);
        }
        copy_trunc(gLines[UI_LINES - 1], line, UI_LINE_LEN);
    }
    invalidate_win();
}

void ui_log_op(uint8_t op, uint32_t len)
{
    const char *name = NULL;
    /* Skip hot streaming chunk frames to keep transfers zero-overhead */
    switch (op) {
    case OP_PING:      return;
    case OP_INFO:      name = "INFO"; break;
    case OP_REBOOT:    name = "REBOOT"; break;
    case OP_SHUTDOWN:    name = "SHUTDOWN"; break;
    case OP_SELF_UPDATE: name = "UPDATE"; break;
    case OP_STAT:      name = "STAT"; break;
    case OP_LS:        name = "LS"; break;
    case OP_GET:       name = "GET"; break;
    case OP_PUT_BEGIN: name = "PUT"; break;
    case OP_PUT_DATA:  return;
    case OP_PUT_ABORT: name = "PUT_ABORT"; break;
    case OP_MKDIR:     name = "MKDIR"; break;
    case OP_RM:        name = "RM"; break;
    case OP_MV:        name = "MV"; break;
    case OP_CP:        name = "CP"; break;
    case OP_LOCK:      name = "LOCK"; break;
    case OP_TOUCH:     name = "TOUCH"; break;
    case OP_CHTYPE:    name = "CHTYPE"; break;
    case OP_DF:        name = "DF"; break;
    case OP_PS:        name = "PS"; break;
    case OP_LAUNCH:    name = "LAUNCH"; break;
    case OP_QUIT:      name = "QUIT"; break;
    case OP_KILL:        name = "KILL"; break;
    case OP_EXEC:        name = "EXEC"; break;
    case OP_SELECT:      name = "SELECT"; break;
    case OP_FORCEQUIT:   name = "FORCEQUIT"; break;
    case OP_MOVE:        return;
    case OP_CLICK:       name = "CLICK"; break;
    case OP_KEY:         name = "KEY"; break;
    case OP_TYPE:        name = "TYPE"; break;
    case OP_SCREENSHOT:  name = "SHOT"; break;
    case OP_WINBOUNDS:   name = "BOUNDS"; break;
    case OP_SHELL_EXEC:  name = "SHELL"; break;
    case OP_SHELL_COMPLETE: return;
    default:           name = "OP"; break;
    }
    (void)len;
    if (name) {
        ui_log(name);
    }
}

void ui_handle_event(const EventRecord *evt, Boolean *wantQuit)
{
    WindowPtr which;
    short     part;
    Rect      dragRect;

    if (!gWin) {
        return;
    }

    switch (evt->what) {
    case updateEvt:
        if ((WindowPtr)evt->message == gWin) {
            BeginUpdate(gWin);
            draw_contents();
            EndUpdate(gWin);
        }
        break;

    case mouseDown:
        part = FindWindow(evt->where, &which);
        if (which == gWin) {
            if (part == inDrag) {
                dragRect = qd.screenBits.bounds;
                DragWindow(gWin, evt->where, &dragRect);
            } else if (part == inGoAway) {
                if (TrackGoAway(gWin, evt->where)) {
                    *wantQuit = true;
                }
            }
        }
        break;

    case keyDown:
    case autoKey:
        if ((evt->modifiers & cmdKey) != 0) {
            char ch = (char)(evt->message & charCodeMask);
            if (ch == 'q' || ch == 'Q') {
                *wantQuit = true;
            }
        }
        break;

    default:
        break;
    }
}
