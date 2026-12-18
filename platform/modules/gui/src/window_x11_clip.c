/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * Purpose: ICCCM CLIPBOARD UTF8_STRING selection owner and bounded paste reader. */
#include "window_x11.h"
#include "base/cleanse.h"
#include "gui/backend_contract.h"
#include <errno.h>
#include <poll.h>
#include <time.h>

bool gui_x11_clip_set(struct gui_window *w, const char *text, size_t len)
{
    struct x11_window *x = w->be;
    if (len > GUI_CLIP_CAP) return false;
    x->api.XSetSelectionOwner(x->dpy, x->clipboard, x->win, CurrentTime);
    if (x->api.XGetSelectionOwner(x->dpy, x->clipboard) != x->win) return false;
    memcpy(x->clip, text, len);
    x->clip[len] = 0;
    x->clip_len = len;
    return true;
}

static bool supply_property(struct x11_window *x, const XSelectionRequestEvent *r, Atom prop)
{
    if (r->target == x->targets) {
        Atom supported[] = {x->targets, x->utf8};
        x->api.XChangeProperty(x->dpy, r->requestor, prop, XA_ATOM, 32, PropModeReplace,
                               (unsigned char *)supported, 2);
        return true;
    }
    if (r->target != x->utf8) return false;
    /* X11 guarantees at least 4096 four-byte units per request. Append in
     * 8 KiB pieces so even a maximum-size selection fits that minimum. */
    size_t start = 0;
    do {
        size_t n = x->clip_len - start;
        if (n > 8192) n = 8192;
        x->api.XChangeProperty(x->dpy, r->requestor, prop, x->utf8, 8,
            start ? PropModeAppend : PropModeReplace, (unsigned char *)x->clip + start, (int)n);
        start += n;
    } while (start < x->clip_len);
    return true;
}

void gui_x11_selection(struct x11_window *x, const XSelectionRequestEvent *r)
{
    if (r->owner != x->win || r->selection != x->clipboard) return;
    Atom prop = r->property ? r->property : r->target;
    XEvent reply = {.xselection = {.type = SelectionNotify, .display = x->dpy,
        .requestor = r->requestor, .selection = r->selection, .target = r->target,
        .property = None, .time = r->time}};
    /* The foreign requestor may disappear before either request arrives. */
    gui_x11_trap_begin(x);
    if (supply_property(x, r, prop)) reply.xselection.property = prop;
    x->api.XSendEvent(x->dpy, r->requestor, False, 0, &reply);
    (void)gui_x11_trap_end(x);
}

struct selection_wait {
    struct x11_window *x;
    unsigned long serial;
};

static Bool clipboard_event(Display *dpy, XEvent *e, XPointer arg)
{
    (void)dpy;
    const struct selection_wait *wait = (const void *)arg;
    const struct x11_window *x = wait->x;
    if (e->type == SelectionRequest) return e->xselectionrequest.owner == x->win;
    if (e->type != SelectionNotify) return False;
    const XSelectionEvent *s = &e->xselection;
    return s->requestor == x->win && s->selection == x->clipboard &&
        s->target == x->utf8 && (s->property == x->property || s->property == None) &&
        s->serial >= wait->serial;
}

static size_t read_property(struct x11_window *x, char *buf, size_t cap)
{
    Atom type;
    int format;
    unsigned long count, remaining;
    unsigned char *bytes = NULL;
    int rc = x->api.XGetWindowProperty(x->dpy, x->win, x->property, 0, GUI_CLIP_CAP / 4,
        False, AnyPropertyType, &type, &format, &count, &remaining, &bytes);
    size_t n = 0;
    if (rc == Success && bytes && format == 8) {
        if (type == x->utf8 && !remaining && count <= GUI_CLIP_CAP)
            n = gpar_clip_copy(buf, cap, (const char *)bytes, count);
        memory_cleanse(bytes, count);
    }
    if (bytes) x->api.XFree(bytes);
    return n;
}

/* Clipboard deadlines must keep moving even if another window is headless. */
static int64_t monotonic_ms(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return -1; // platform-ok: X11 poll deadline
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static bool wait_selection(struct selection_wait *wait)
{
    struct x11_window *x = wait->x;
    int64_t start = monotonic_ms();
    struct pollfd fd = {ConnectionNumber(x->dpy), POLLIN, 0};
    for (;;) {
        int64_t now = monotonic_ms();
        if (start < 0 || now < start || now - start >= 250) return false;
        XEvent e;
        if (x->api.XCheckIfEvent(x->dpy, &e, clipboard_event, (XPointer)wait)) {
            if (e.type == SelectionNotify) return e.xselection.property != None;
            gui_x11_selection(x, &e.xselectionrequest);
            continue;
        }
        int rc = poll(&fd, 1, (int)(250 - (now - start)));
        if (rc < 0 && errno == EINTR) continue;
        if (rc <= 0 || !(fd.revents & POLLIN)) return false;
    }
}

size_t gui_x11_clip_get(struct gui_window *w, char *buf, size_t cap)
{
    struct x11_window *x = w->be;
    buf[0] = 0;
    Window owner = x->api.XGetSelectionOwner(x->dpy, x->clipboard);
    if (owner == None) return 0;
    if (owner == x->win) return gpar_clip_copy(buf, cap, x->clip, x->clip_len);
    x->api.XDeleteProperty(x->dpy, x->win, x->property);
    struct selection_wait wait = {x, NextRequest(x->dpy)};
    x->api.XConvertSelection(x->dpy, x->clipboard, x->utf8, x->property, x->win, CurrentTime);
    x->api.XFlush(x->dpy);
    size_t n = wait_selection(&wait) ? read_property(x, buf, cap) : 0;
    x->api.XDeleteProperty(x->dpy, x->win, x->property);
    x->api.XFlush(x->dpy);
    return n;
}

#if defined(ZCL_TESTING)
size_t gui_x11_test_clip_copy(char *buf, size_t cap, const void *src, size_t len)
{
    return gpar_clip_copy(buf, cap, src, len);
}
#endif
