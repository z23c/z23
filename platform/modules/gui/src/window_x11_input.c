/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * Purpose: X11 keyboard, XIM UTF-8, mouse, wheel, resize and close event translation. */
#include "window_x11.h"
#include "gui/draw.h"
#include "gui/backend_contract.h"
#include "base/safe_alloc.h"

static uint32_t modifiers(unsigned state)
{
    uint32_t mods = 0;
    if (state & ShiftMask) mods |= GUI_MOD_SHIFT;
    if (state & ControlMask) mods |= GUI_MOD_CTRL;
    if (state & Mod1Mask) mods |= GUI_MOD_ALT;
    if (state & Mod4Mask) mods |= GUI_MOD_SUPER;
    return mods;
}

static void push_text(struct gui_window *w, unsigned mods, uint32_t cp)
{
    if (cp < 32 || (cp >= 127 && cp < 160)) return;
    struct gui_event ev = {.type = GUI_EV_TEXT, .mods = mods, .text = {cp}};
    gui_ring_push(w, &ev);
}

static void lookup_legacy(struct gui_window *w, XKeyEvent *key, unsigned mods)
{
    struct x11_window *x = w->be;
    char bytes[64];
    KeySym sym = NoSymbol;
    int n = x->api.XLookupString(key, bytes, sizeof bytes, &sym, NULL);
    for (int i = 0; i < n; ++i) push_text(w, mods, (unsigned char)bytes[i]);
    if (!n && sym >= 0x01000100 && sym <= 0x0110ffff) {
        uint32_t cp = (uint32_t)sym & 0xffffff;
        if (cp < 0xd800 || cp > 0xdfff) push_text(w, mods, cp);
    }
}

static void lookup_text(struct gui_window *w, XKeyEvent *key, unsigned mods)
{
    struct x11_window *x = w->be;
    char local[64];
    KeySym sym = NoSymbol;
    if (!x->ic) {
        lookup_legacy(w, key, mods);
        return;
    }
    char *buf = local;
    Status status;
    int n = x->api.Xutf8LookupString(x->ic, key, buf, sizeof local, &sym, &status);
    if (status == XBufferOverflow) {
        if (n <= 0 || n > (int)GUI_CLIP_CAP) return;
        buf = zcl_malloc((size_t)n, "gui_x11_commit");
        if (!buf) return;
        n = x->api.Xutf8LookupString(x->ic, key, buf, n, &sym, &status);
    }
    if (status == XLookupChars || status == XLookupBoth) {
        size_t i = 0;
        while (n > 0 && i < (size_t)n) push_text(w, mods, gui_utf8_next(buf, (size_t)n, &i));
    }
    if (buf != local) free(buf);
}

static void keyboard(struct gui_window *w, XKeyEvent *key)
{
    struct x11_window *x = w->be;
    if (key->keycode >= sizeof x->keys / sizeof x->keys[0]) return;
    bool down = key->type == KeyPress;
    unsigned mods = modifiers(key->state);
    struct gui_event ev = {.type = GUI_EV_KEY, .mods = mods,
        .key = {gpar_lookup_key(GPAR_X11, (uint32_t)x->api.XLookupKeysym(key, 0)), key->keycode, down, down && x->keys[key->keycode]}};
    x->keys[key->keycode] = down;
    gui_ring_push(w, &ev);
    if (down && !(mods & GUI_MOD_CTRL)) lookup_text(w, key, mods);
}

static uint8_t click_count(struct x11_window *x, const XButtonEvent *b)
{
    int64_t dx = (int64_t)b->x - x->last_x, dy = (int64_t)b->y - x->last_y;
    uint32_t elapsed = (uint32_t)b->time - (uint32_t)x->last_time;
    bool twice = b->button == x->last_button && elapsed <= 500 &&
                 dx >= -4 && dx <= 4 && dy >= -4 && dy <= 4;
    x->last_button = twice ? 0 : b->button;
    x->last_x = b->x;
    x->last_y = b->y;
    x->last_time = b->time;
    return twice ? 2 : 1;
}

static void button(struct gui_window *w, const XButtonEvent *b)
{
    static const int wheel[][2] = {{0, 1}, {0, -1}, {-1, 0}, {1, 0}};
    struct gui_event ev = {.mods = modifiers(b->state)};
    bool down = b->type == ButtonPress;
    if (b->button == 0 || b->button > 7) return;
    if (b->button <= 3) {
        ev.type = GUI_EV_MOUSE_BUTTON;
        ev.button.x = b->x;
        ev.button.y = b->y;
        ev.button.button = gpar_button(GPAR_X11, b->button);
        ev.button.down = down;
        ev.button.clicks = down ? click_count(w->be, b) : 1;
    } else {
        if (!down) return;
        if (!gpar_wheel_event(GPAR_X11, (float)wheel[b->button - 4][0],
            (float)wheel[b->button - 4][1], false, b->x, b->y, ev.mods, &ev)) return;
    }
    gui_ring_push(w, &ev);
}

static void focus(struct gui_window *w, XFocusChangeEvent *e)
{
    struct x11_window *x = w->be;
    if (e->mode != NotifyNormal || e->detail == NotifyInferior) return;
    bool gained = e->type == FocusIn;
    if (!gained) {
        memset(x->keys, 0, sizeof x->keys);
        x->last_button = 0;
        if (x->ic) x->api.XUnsetICFocus(x->ic);
    } else if (x->ic) x->api.XSetICFocus(x->ic);
    struct gui_event ev = {.type = GUI_EV_FOCUS, .focus = {gained}};
    gui_ring_push(w, &ev);
}

static void window_event(struct gui_window *w, XEvent *e)
{
    struct x11_window *x = w->be;
    struct gui_event ev = {0};
    switch (e->type) {
    case ConfigureNotify:
        (void)gui_geometry_apply(w, e->xconfigure.width, e->xconfigure.height, w->scale);
        return;
    case ClientMessage:
        if (e->xclient.message_type != x->protocols || e->xclient.format != 32 ||
            (Atom)e->xclient.data.l[0] != x->wm_delete) return;
        ev.type = GUI_EV_CLOSE;
        break;
    case Expose:
        if (e->xexpose.count) return;
        ev.type = GUI_EV_EXPOSE;
        break;
    default: return;
    }
    gui_ring_push(w, &ev);
}

void gui_x11_input(struct gui_window *w, XEvent *e)
{
    struct x11_window *x = w->be;
    if (e->type == MappingNotify) {
        x->api.XRefreshKeyboardMapping(&e->xmapping);
        return;
    }
    if (e->xany.window != x->win) return;
    switch (e->type) {
    case KeyPress: case KeyRelease: keyboard(w, &e->xkey); break;
    case ButtonPress: case ButtonRelease: button(w, &e->xbutton); break;
    case FocusIn: case FocusOut: focus(w, &e->xfocus); break;
    case MotionNotify: {
        struct gui_event ev = {.type = GUI_EV_MOUSE_MOVE, .mods = modifiers(e->xmotion.state),
                               .move = {e->xmotion.x, e->xmotion.y}};
        gui_ring_push(w, &ev);
        break;
    }
    default: window_event(w, e); break;
    }
}
