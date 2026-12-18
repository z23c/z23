/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * Purpose: private backend vtable, event ring and timer table of gui windows. */
#ifndef ZCL_GUI_INTERNAL_H
#define ZCL_GUI_INTERNAL_H

#include <stdatomic.h>

#include "gui/window.h"

#define GUI_RING_CAP 256u
#define GUI_TIMER_CAP 8u
#define GUI_CLIP_CAP 65536u

struct gui_window;

struct gui_backend_ops {
    bool (*open)(struct gui_window *w, const struct gui_window_desc *d,
                 char *err, size_t cap);
    void (*close)(struct gui_window *w);
    /* Pump native messages into the ring, blocking at most ms (-1 forever). */
    void (*wait_native)(struct gui_window *w, int32_t ms);
    void (*wake)(struct gui_window *w);
    /* Optional backend-owned CPU framebuffer, released by close. */
    uint32_t *(*resize_frame)(struct gui_window *w, int32_t width, int32_t height);
    bool (*present)(struct gui_window *w, const struct gui_rect *r, size_t n);
    bool (*clip_set)(struct gui_window *w, const char *utf8, size_t len);
    size_t (*clip_get)(struct gui_window *w, char *buf, size_t cap);
    void (*set_title)(struct gui_window *w, const char *utf8);
    void (*set_cursor)(struct gui_window *w, enum gui_cursor c);
    bool (*set_mouse_mode)(struct gui_window *w, enum gui_mouse_mode m);
    bool (*set_fullscreen)(struct gui_window *w, bool on);
    bool (*gl_make_current)(struct gui_window *w);
    bool (*gl_swap)(struct gui_window *w);
    bool (*gl_interval)(struct gui_window *w, int interval);
    void *(*gl_proc)(struct gui_window *w, const char *name);
};

extern const struct gui_backend_ops gui_backend_headless;
#if defined(__linux__)
extern const struct gui_backend_ops gui_backend_x11;
#endif
#if defined(__APPLE__)
extern const struct gui_backend_ops gui_backend_cocoa;
#endif
#if defined(_WIN32)
extern const struct gui_backend_ops gui_backend_win32;
bool gui_win32_gl_probe(void);
/* GL half of the win32 backend (window_win32_gl.c). */
bool gui_win32_gl_create(struct gui_window *w, void *hwnd,
                         const struct gui_gl_desc *g, char *err, size_t cap);
void gui_win32_gl_destroy(struct gui_window *w);
bool gui_win32_gl_make_current(struct gui_window *w);
bool gui_win32_gl_swap(struct gui_window *w);
bool gui_win32_gl_interval(struct gui_window *w, int interval);
void *gui_win32_gl_proc(struct gui_window *w, const char *name);
#endif

#include <string.h>

/* Cast a GetProcAddress-style result to a function pointer without an ISO C
 * object/function pointer conversion. */
#define GUI_FN_CAST(T, p) __extension__({ __typeof__(p) gp_ = (p); T gf_; memcpy(&gf_, &gp_, sizeof gf_); gf_; })

struct gui_timer {
    bool used, repeat;
    uint32_t id, interval_ms;
    uint64_t due_ns;
};

struct gui_window {
    const struct gui_backend_ops *ops;
    enum gui_backend_kind kind;
    enum gui_surface_kind surface;
    struct gui_event ring[GUI_RING_CAP];
    size_t head, count;
    bool close_pending; /* Full geometry-only ring must retain its paired tail. */
    struct gui_timer timers[GUI_TIMER_CAP];
    int32_t w, h; /* client size, physical px */
    int32_t min_w, min_h;
    float scale;
    uint32_t *fb;
    int32_t fb_w, fb_h;
    /* Latest native geometry waits until its entire event batch can commit. */
    bool geometry_pending;
    int32_t pending_w, pending_h;
    float pending_scale;
    atomic_bool wake_pending;
    void *be;     /* backend state */
    void *be_gl;  /* GL state (win32) */
    gui_live_fn live_fn; /* modal size/move loop hook */
    void *live_user;
    bool in_live;
    bool fullscreen; /* set only after a backend applies the request */
};

/* Win32 text helpers shared by window_win32.c and window_win32_clip.c. */
#if defined(_WIN32)
/* "what (Windows error N)" into err; shared by the window and GL halves. */
void gui_win32_err_last(char *err, size_t cap, const char *what);
int gui_win32_utf8_to_wide(const char *s, size_t len, wchar_t *out, int cap);
bool gui_win32_clip_set(void *hwnd, const char *utf8, size_t len);
size_t gui_win32_clip_get(void *hwnd, char *buf, size_t cap);
#endif

/* Run the live hook once (modal loops only); re-entry is ignored. */
void gui_live_tick(struct gui_window *w);

/* Backends call this from the thread that pumps events. */
void gui_ring_push(struct gui_window *w, const struct gui_event *ev);
/* Transactional geometry: CPU allocation and ring capacity precede publication.
 * CPU frames are bounded to 256 MiB; GL geometry allocates no CPU frame. */
bool gui_geometry_apply(struct gui_window *w, int32_t pw, int32_t ph, float scale);
void gui_geometry_defer(struct gui_window *w, int32_t pw, int32_t ph, float scale);
/* Virtual clock used by the headless backend. */
void gui_virtual_clock_set(bool on);
void gui_virtual_clock_advance(uint64_t ns);

#endif
