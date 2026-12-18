/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * Purpose: private X11 window state, dynamic Xlib dispatch table and helpers. */
#ifndef ZCL_GUI_WINDOW_X11_H
#define ZCL_GUI_WINDOW_X11_H
#include "gui_internal.h"
#include <X11/Xlib.h>
#include <X11/Xutil.h>
#include <X11/Xatom.h>
#include <X11/XKBlib.h>

#define GUI_X11_FUNCTIONS(F) \
    F(XOpenDisplay) F(XCloseDisplay) F(XSetErrorHandler) F(XSync) F(XCreateSimpleWindow) F(XSelectInput) \
    F(XInternAtom) F(XSetWMProtocols) F(XSetWMNormalHints) F(XMapWindow) \
    F(XStoreName) F(XChangeProperty) F(XSendEvent) F(XFlush) F(XPending) \
    F(XNextEvent) F(XPeekEvent) F(XCreateImage) F(XPutImage) \
    F(XDefineCursor) F(XCreateFontCursor) F(XCreateBitmapFromData) \
    F(XCreatePixmapCursor) F(XFreePixmap) F(XFreeCursor) F(XOpenIM) \
    F(XSetLocaleModifiers) F(XRefreshKeyboardMapping) F(XCreateIC) F(XDestroyIC) F(XCloseIM) F(XSetICFocus) F(XUnsetICFocus) \
    F(XkbSetDetectableAutoRepeat) F(XGetICValues) F(XFilterEvent) F(XLookupString) F(XLookupKeysym) F(Xutf8LookupString) \
    F(XSetSelectionOwner) F(XGetSelectionOwner) F(XConvertSelection) \
    F(XCheckIfEvent) F(XGetWindowProperty) F(XDeleteProperty) F(XFree)

struct x11_window {
    struct {
#define GUI_X11_FIELD(name) __typeof__(&name) name;
        GUI_X11_FUNCTIONS(GUI_X11_FIELD)
#undef GUI_X11_FIELD
    } api;
    void *lib;
    Display *dpy;
    Window win;
    XIM im;
    XIC ic;
    XImage *image;
    Atom protocols, wm_delete, utf8, clipboard, targets, property;
    Cursor cursor, invisible;
    bool detectable_repeat, hidden, keys[256];
    unsigned last_button;
    Time last_time;
    int last_x, last_y;
    int wake_fd[2];
    char clip[GUI_CLIP_CAP + 1];
    size_t clip_len;
};

void gui_x11_input(struct gui_window *w, XEvent *event);
bool gui_x11_present(struct gui_window *w, const struct gui_rect *rects, size_t count);
bool gui_x11_clip_set(struct gui_window *w, const char *text, size_t len);
size_t gui_x11_clip_get(struct gui_window *w, char *buf, size_t cap);
void gui_x11_trap_begin(struct x11_window *x);
bool gui_x11_trap_end(struct x11_window *x);
void gui_x11_selection(struct x11_window *x, const XSelectionRequestEvent *request);
#if defined(ZCL_TESTING)
bool gui_x11_test_load(void *(*open_fn)(const char *, int),
                       void *(*symbol_fn)(void *, const char *), int (*close_fn)(void *));
bool gui_x11_test_pack(struct gui_window *w, XImage *im, struct gui_rect r);
bool gui_x11_test_pipe(struct x11_window *x);
void gui_x11_test_wait(int connection, int wake, int32_t ms);
size_t gui_x11_test_clip_copy(char *buf, size_t cap, const void *src, size_t len);
#endif
#endif
