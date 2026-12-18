/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * Purpose: backend selection, event ring, timers, wake, CPU frame, PNG and
 * SHA3 of frames shared by every window backend. */
#include "gui_internal.h"
#include "gui/backend_contract.h"

#include <stdio.h>
#include <string.h>
#include <time.h>
#include <math.h>

#include "base/safe_alloc.h"
#include "base/serialize_le.h"
#include "sha3/sha3.h"
#include "util/png_writer.h"

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#endif

static atomic_bool g_virtual;
static _Atomic uint64_t g_virtual_ns;

void gui_virtual_clock_set(bool on) { atomic_store(&g_virtual, on); }

float gui_wheel_notch(float delta, bool precise)
{
    if (precise) return delta / 10.0f;
    return delta;
}
void gui_virtual_clock_advance(uint64_t ns)
{
    atomic_fetch_add(&g_virtual_ns, ns);
}

uint64_t gui_now_ns(void)
{
    if (atomic_load(&g_virtual)) return atomic_load(&g_virtual_ns);
#if defined(_WIN32)
    LARGE_INTEGER f, c;
    QueryPerformanceFrequency(&f);
    QueryPerformanceCounter(&c);
    return (uint64_t)((double)c.QuadPart * 1e9 / (double)f.QuadPart);
#else
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts); // platform-ok: the window layer is itself an OS seam (Win32 uses QueryPerformanceCounter above)
    return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
#endif
}

static void set_err(char *err, size_t cap, const char *msg)
{
    if (err && cap) snprintf(err, cap, "%s", msg);
}

/* Resolve only the compiled host adapter; unknown enum values fail closed. */
static bool gui_backend_resolve(enum gui_backend_kind *kind,
                                enum gui_surface_kind surface,
                                const struct gui_backend_ops **ops,
                                char *err, size_t cap)
{
#if defined(_WIN32)
    enum gui_backend_kind host = GUI_BACKEND_WIN32;
    const struct gui_backend_ops *native = &gui_backend_win32;
#elif defined(__APPLE__)
    enum gui_backend_kind host = GUI_BACKEND_COCOA;
    const struct gui_backend_ops *native = &gui_backend_cocoa;
#elif defined(__linux__)
    enum gui_backend_kind host = GUI_BACKEND_X11;
    const struct gui_backend_ops *native = &gui_backend_x11;
#else
    enum gui_backend_kind host = GUI_BACKEND_AUTO;
    const struct gui_backend_ops *native = NULL;
#endif
    if (*kind == GUI_BACKEND_AUTO) *kind = host;
    *ops = *kind == GUI_BACKEND_HEADLESS ? &gui_backend_headless : native;
    if (*kind != GUI_BACKEND_HEADLESS && *kind != host) *ops = NULL;
    if (!*ops) {
        set_err(err, cap, "requested window backend is not built on this platform");
        return false;
    }
    if (surface == GUI_SURFACE_GL && *kind != GUI_BACKEND_WIN32) {
        set_err(err, cap, "GL surfaces are not available on this backend");
        return false;
    }
    return true;
}

bool gui_window_open(const struct gui_window_desc *d, struct gui_window **out,
                     char *err, size_t err_cap)
{
    if (!d || !out || d->width <= 0 || d->height <= 0) {
        set_err(err, err_cap, "invalid window description");
        return false;
    }
    enum gui_backend_kind kind = d->backend;
    const struct gui_backend_ops *ops = NULL;
    if (!gui_backend_resolve(&kind, d->surface, &ops, err, err_cap))
        return false;
    struct gui_window *w = zcl_calloc(1, sizeof(*w), "gui_window");
    if (!w) {
        set_err(err, err_cap, "out of memory opening a window");
        return false;
    }
    w->ops = ops;
    w->kind = kind;
    w->surface = d->surface ? d->surface : GUI_SURFACE_CPU;
    w->scale = 1.0f;
    w->min_w = d->min_width;
    w->min_h = d->min_height;
    atomic_init(&w->wake_pending, false);
    if (!ops->open(w, d, err, err_cap)) {
        free(w);
        return false;
    }
    if (kind != GUI_BACKEND_HEADLESS) gui_virtual_clock_set(false);
    *out = w;
    return true;
}

void gui_window_close(struct gui_window *w)
{
    if (!w) return;
    w->ops->close(w);
    if (!w->ops->resize_frame) free(w->fb);
    free(w);
}

static void ring_full_close(struct gui_window *w, const struct gui_event *ev)
{
    for (size_t i = w->count; i > 0; i--) {
        size_t at = (w->head + i - 1) % GUI_RING_CAP;
        if (w->ring[at].type == GUI_EV_SCALE || w->ring[at].type == GUI_EV_RESIZE)
            continue;
        w->ring[at] = *ev;
        return;
    }
    w->close_pending = true;
}

static bool ring_coalesce(struct gui_window *w, const struct gui_event *e)
{
    if (!w->count) return false;
    if (e->type != GUI_EV_MOUSE_MOVE && e->type != GUI_EV_MOUSE_RELATIVE &&
        e->type != GUI_EV_RESIZE) return false;
    size_t last = (w->head + w->count - 1) % GUI_RING_CAP;
    if (w->ring[last].type != e->type) return false;
    /* A scale event and its following resize describe the same geometry. */
    size_t prev = (last + GUI_RING_CAP - 1) % GUI_RING_CAP;
    if (e->type == GUI_EV_RESIZE && w->count > 1 && w->ring[prev].type == GUI_EV_SCALE &&
        w->ring[prev].size.scale == e->size.scale)
        w->ring[prev].size = e->size;
    w->ring[last] = *e;
    return true;
}

void gui_ring_push(struct gui_window *w, const struct gui_event *ev)
{
    struct gui_event e = *ev;
    if (!e.time_ns) e.time_ns = gui_now_ns();
    if (ring_coalesce(w, &e)) return;
    if (w->count == GUI_RING_CAP) {
        if (e.type == GUI_EV_CLOSE) ring_full_close(w, &e);
        return;
    }
    w->ring[(w->head + w->count) % GUI_RING_CAP] = e;
    w->count++;
}

/* CPU surfaces share a checked physical-pixel budget across adapters. Native
 * Cocoa conversion additionally keeps its 8192 px / 4x policy at the seam. */
static bool geometry_valid(const struct gui_window *w, int32_t pw, int32_t ph,
                           float scale)
{
    if (pw <= 0 || ph <= 0 || !isfinite(scale) || scale <= 0) return false;
    if (w->surface == GUI_SURFACE_GL) return true;
    if (pw > INT16_MAX || ph > INT16_MAX) return false;
    return (uint64_t)pw * (uint64_t)ph <= (256u * 1024u * 1024u) / 4u;
}

static bool geometry_frame(struct gui_window *w, int32_t pw, int32_t ph)
{
    if (w->surface == GUI_SURFACE_GL) return true;
    if (w->fb && w->fb_w == pw && w->fb_h == ph) return true;
    uint32_t *fb = w->ops->resize_frame ? w->ops->resize_frame(w, pw, ph) :
        zcl_calloc((size_t)pw * (size_t)ph, sizeof *fb, "gui_framebuffer");
    if (!fb) {
        fprintf(stderr, "gui: geometry allocation refused for %dx%d\n", pw, ph);
        return false;
    }
    if (!w->ops->resize_frame) free(w->fb);
    w->fb = fb;
    w->fb_w = pw;
    w->fb_h = ph;
    return true;
}

static struct gpar_batch geometry_events(const struct gui_window *w,
                                         int32_t pw, int32_t ph, float scale)
{
    struct gpar_batch batch = {0};
    struct gpar_geometry before = {.frame = {.w = w->w, .h = w->h},
                                    .scale = w->scale};
    struct gpar_geometry after = {{pw, ph, (size_t)pw * 4,
                                    (size_t)pw * (size_t)ph * 4}, scale};
    if (w->surface != GUI_SURFACE_GL) {
        (void)gpar_geometry_transition(&before, &after, &batch);
        return batch;
    }
    if (scale != w->scale)
        batch.events[batch.count++] = (struct gui_event){
            .type = GUI_EV_SCALE, .size = {pw, ph, scale}};
    if (pw != w->w || ph != w->h)
        batch.events[batch.count++] = (struct gui_event){
            .type = GUI_EV_RESIZE, .size = {pw, ph, scale}};
    return batch;
}

static bool geometry_capacity(const struct gui_window *w,
                               const struct gpar_batch *batch)
{
    if (GUI_RING_CAP - w->count >= batch->count) return true;
    if (batch->count != 1 || batch->events[0].type != GUI_EV_RESIZE) return false;
    size_t last = (w->head + w->count - 1) % GUI_RING_CAP;
    size_t prev = (last + GUI_RING_CAP - 1) % GUI_RING_CAP;
    return w->ring[last].type == GUI_EV_RESIZE && w->ring[prev].type != GUI_EV_SCALE;
}

static void geometry_remember(struct gui_window *w, int32_t pw, int32_t ph, float scale)
{
    w->pending_w = pw;
    w->pending_h = ph;
    w->pending_scale = scale;
    w->geometry_pending = true;
}

void gui_geometry_defer(struct gui_window *w, int32_t pw, int32_t ph, float scale)
{
    if (geometry_valid(w, pw, ph, scale)) geometry_remember(w, pw, ph, scale);
}

bool gui_geometry_apply(struct gui_window *w, int32_t pw, int32_t ph, float scale)
{
    if (!w || !geometry_valid(w, pw, ph, scale)) return false;
    geometry_remember(w, pw, ph, scale);
    struct gpar_batch batch = geometry_events(w, pw, ph, scale);
    if (!geometry_capacity(w, &batch)) return false;
    if (!geometry_frame(w, pw, ph)) return false;
    w->w = pw;
    w->h = ph;
    w->scale = scale;
    w->geometry_pending = false;
    for (size_t i = 0; i < batch.count; i++) gui_ring_push(w, &batch.events[i]);
    return true;
}

bool gui_window_timer_set(struct gui_window *w, uint32_t id, uint32_t ms,
                          bool repeat)
{
    if (!w) return false;
    struct gui_timer *slot = NULL;
    for (size_t i = 0; i < GUI_TIMER_CAP; i++) {
        if (w->timers[i].used && w->timers[i].id == id) {
            slot = &w->timers[i];
            break;
        }
        if (!w->timers[i].used && !slot) slot = &w->timers[i];
    }
    if (!slot) return false;
    *slot = (struct gui_timer){ .used = true, .repeat = repeat, .id = id,
        .interval_ms = ms,
        .due_ns = gui_now_ns() + (uint64_t)ms * 1000000ull };
    return true;
}

void gui_window_timer_cancel(struct gui_window *w, uint32_t id)
{
    if (!w) return;
    for (size_t i = 0; i < GUI_TIMER_CAP; i++)
        if (w->timers[i].used && w->timers[i].id == id)
            w->timers[i].used = false;
}

/* Queue an event for the earliest expired timer. Returns true if queued. */
static bool timers_expire(struct gui_window *w, uint64_t now)
{
    struct gui_timer *best = NULL;
    for (size_t i = 0; i < GUI_TIMER_CAP; i++)
        if (w->timers[i].used && w->timers[i].due_ns <= now &&
            (!best || w->timers[i].due_ns < best->due_ns))
            best = &w->timers[i];
    if (!best) return false;
    struct gui_event e = { .type = GUI_EV_TIMER, .timer = { best->id } };
    gui_ring_push(w, &e);
    if (best->repeat) {
        uint64_t step = (uint64_t)(best->interval_ms ? best->interval_ms : 1) *
                        1000000ull;
        best->due_ns += step;
        if (best->due_ns <= now) best->due_ns = now + step;
    } else {
        best->used = false;
    }
    return true;
}

static bool pop(struct gui_window *w, struct gui_event *ev)
{
    if (w->close_pending) {
        w->close_pending = false;
        if (ev) *ev = (struct gui_event){.type = GUI_EV_CLOSE, .time_ns = gui_now_ns()};
        return true;
    }
    if (!w->count) return false;
    if (ev) *ev = w->ring[w->head];
    w->head = (w->head + 1) % GUI_RING_CAP;
    w->count--;
    return true;
}

/* Milliseconds to block: the caller's remaining time bounded by the next
 * timer. -1 means no bound at all. */
static int64_t wait_budget(const struct gui_window *w, int64_t remain,
                           uint64_t now)
{
    if (w->geometry_pending && (remain < 0 || remain > 16)) remain = 16;
    for (size_t i = 0; i < GUI_TIMER_CAP; i++) {
        if (!w->timers[i].used) continue;
        int64_t d = w->timers[i].due_ns > now
            ? (int64_t)((w->timers[i].due_ns - now + 999999ull) / 1000000ull)
            : 0;
        if (remain < 0 || d < remain) remain = d;
    }
    return remain > INT32_MAX ? INT32_MAX : remain;
}

bool gui_window_wait(struct gui_window *w, int32_t timeout_ms,
                     struct gui_event *ev)
{
    if (!w) return false;
    uint64_t start = gui_now_ns();
    bool waited = false;
    for (;;) {
        if (w->geometry_pending)
            (void)gui_geometry_apply(w, w->pending_w, w->pending_h,
                                     w->pending_scale);
        if (pop(w, ev)) return true;
        if (atomic_exchange(&w->wake_pending, false)) {
            if (ev)
                *ev = (struct gui_event){ .type = GUI_EV_WAKE,
                                          .time_ns = gui_now_ns() };
            return true;
        }
        uint64_t now = gui_now_ns();
        if (timers_expire(w, now)) continue;
        int64_t remain = -1;
        if (timeout_ms >= 0) {
            remain = (int64_t)timeout_ms - (int64_t)((now - start) / 1000000ull);
            if (remain < 0) remain = 0;
            if (remain == 0 && waited) return false;
        }
        w->ops->wait_native(w, (int32_t)wait_budget(w, remain, now));
        waited = true;
    }
}

void gui_window_set_live_hook(struct gui_window *w, gui_live_fn fn, void *user)
{
    if (!w) return;
    w->live_fn = fn;
    w->live_user = user;
}

void gui_live_tick(struct gui_window *w)
{
    if (!w || !w->live_fn || w->in_live) return;
    w->in_live = true;
    w->live_fn(w->live_user);
    w->in_live = false;
}

bool gui_rect_clip_frame(struct gui_rect *r, int32_t w, int32_t h)
{
    return r && gpar_clip_dirty(*r, w, h, r);
}

int32_t gui_dib_src_y(int32_t fb_h, const struct gui_rect *r)
{
    return fb_h - r->y - r->h;
}

void gui_window_wake(struct gui_window *w)
{
    if (!w) return;
    atomic_store(&w->wake_pending, true);
    w->ops->wake(w);
}

void gui_window_size(const struct gui_window *w, int32_t *pw, int32_t *ph,
                     float *scale)
{
    if (!w) return;
    if (pw) *pw = w->w;
    if (ph) *ph = w->h;
    if (scale) *scale = w->scale;
}

void gui_window_set_title(struct gui_window *w, const char *utf8)
{
    if (w && utf8 && w->ops->set_title) w->ops->set_title(w, utf8);
}
void gui_window_set_cursor(struct gui_window *w, enum gui_cursor c)
{
    if (w && w->ops->set_cursor) w->ops->set_cursor(w, c);
}
bool gui_window_set_mouse_mode(struct gui_window *w, enum gui_mouse_mode m)
{
    return w && w->ops->set_mouse_mode && w->ops->set_mouse_mode(w, m);
}
bool gui_window_set_fullscreen(struct gui_window *w, bool on)
{
    bool ok;
    if (!w || !w->ops->set_fullscreen) return false;
    ok = w->ops->set_fullscreen(w, on);
    if (ok) w->fullscreen = on;
    return ok;
}
bool gui_window_is_fullscreen(const struct gui_window *w)
{
    return w && w->fullscreen;
}
void gui_window_set_text_input(struct gui_window *w, bool on,
                               struct gui_rect caret)
{
    (void)w; (void)on; (void)caret; /* IME position hint: later lane */
}
bool gui_clipboard_set_text(struct gui_window *w, const char *utf8, size_t len)
{
    return w && utf8 && len <= GUI_CLIP_CAP && w->ops->clip_set &&
           w->ops->clip_set(w, utf8, len);
}
size_t gui_clipboard_get_text(struct gui_window *w, char *buf, size_t cap)
{
    if (!w || !buf || !cap || !w->ops->clip_get) return 0;
    return w->ops->clip_get(w, buf, cap);
}

bool gui_cpu_acquire(struct gui_window *w, struct gui_cpu_frame *out)
{
    if (!w || !out || w->surface != GUI_SURFACE_CPU) return false;
    if (!geometry_valid(w, w->w, w->h, w->scale)) return false;
    if (!geometry_frame(w, w->w, w->h)) return false;
    *out = (struct gui_cpu_frame){w->fb, w->fb_w, w->fb_h, w->fb_w, w->scale};
    return true;
}

bool gui_cpu_present(struct gui_window *w, const struct gui_rect *rects,
                     size_t n)
{
    if (!w || !w->fb || w->surface != GUI_SURFACE_CPU) return false;
    return w->ops->present(w, rects, n);
}

bool gui_gl_make_current(struct gui_window *w)
{
    return w && w->surface == GUI_SURFACE_GL && w->ops->gl_make_current &&
           w->ops->gl_make_current(w);
}
bool gui_gl_swap(struct gui_window *w)
{
    return w && w->surface == GUI_SURFACE_GL && w->ops->gl_swap &&
           w->ops->gl_swap(w);
}
bool gui_gl_set_swap_interval(struct gui_window *w, int interval)
{
    return w && w->ops->gl_interval && w->ops->gl_interval(w, interval);
}
void *gui_gl_proc(struct gui_window *w, const char *name)
{
    return (w && name && w->ops->gl_proc) ? w->ops->gl_proc(w, name) : NULL;
}
bool gui_gl_available(enum gui_backend_kind b)
{
#if defined(_WIN32)
    if (b == GUI_BACKEND_AUTO || b == GUI_BACKEND_WIN32)
        return gui_win32_gl_probe();
#else
    (void)b;
#endif
    return false;
}

void gui_frame_sha3(const struct gui_cpu_frame *f, uint8_t out[32])
{
    struct sha3_256_ctx c;
    sha3_256_init(&c);
    uint8_t hdr[8];
    zcl_write_u32_le(hdr, (uint32_t)f->width);
    zcl_write_u32_le(hdr + 4, (uint32_t)f->height);
    sha3_256_write(&c, hdr, 8);
    for (int32_t y = 0; y < f->height; y++) {
        unsigned char row[3 * 4096];
        for (int32_t x0 = 0; x0 < f->width; x0 += 4096) {
            int32_t n = f->width - x0 > 4096 ? 4096 : f->width - x0;
            for (int32_t x = 0; x < n; x++) {
                uint32_t p = f->pixels[(size_t)y * (size_t)f->stride_px +
                                       (size_t)(x0 + x)];
                row[3 * x] = (unsigned char)(p >> 16);
                row[3 * x + 1] = (unsigned char)(p >> 8);
                row[3 * x + 2] = (unsigned char)p;
            }
            sha3_256_write(&c, row, (size_t)n * 3u);
        }
    }
    sha3_256_finalize(&c, out);
}

static FILE *open_utf8(const char *path)
{
#if defined(_WIN32)
    wchar_t wp[1024];
    if (MultiByteToWideChar(CP_UTF8, 0, path, -1, wp, 1024) <= 0) return NULL;
    return _wfopen(wp, L"wb");
#else
    return fopen(path, "wb");
#endif
}

/* XRGB rows to packed RGB; the caller frees. NULL on allocation failure. */
static uint8_t *frame_to_rgb(const struct gui_cpu_frame *f)
{
    size_t px = (size_t)f->width * (size_t)f->height;
    uint8_t *rgb = zcl_malloc(px * 3u, "gui_png_rgb");
    if (!rgb) return NULL;
    for (int32_t y = 0; y < f->height; y++)
        for (int32_t x = 0; x < f->width; x++) {
            uint32_t p = f->pixels[(size_t)y * (size_t)f->stride_px + (size_t)x];
            uint8_t *o = rgb + ((size_t)y * (size_t)f->width + (size_t)x) * 3u;
            o[0] = (uint8_t)(p >> 16);
            o[1] = (uint8_t)(p >> 8);
            o[2] = (uint8_t)p;
        }
    return rgb;
}

/* Encode to a heap PNG (caller frees); *len is its size. */
static uint8_t *encode_png(const uint8_t *rgb, const struct gui_cpu_frame *f, size_t *len)
{
    size_t need = 0;
    if (!png_encode_rgb(rgb, (uint32_t)f->width, (uint32_t)f->height, NULL, 0, &need) || !need) return NULL;
    uint8_t *png = zcl_malloc(need, "gui_png_bytes");
    if (!png) return NULL;
    if (!png_encode_rgb(rgb, (uint32_t)f->width, (uint32_t)f->height, png, need, len)) {
        free(png);
        return NULL;
    }
    return png;
}

bool gui_frame_write_png(const struct gui_cpu_frame *f, const char *path_utf8)
{
    if (!f || !f->pixels || !path_utf8 || f->width <= 0 || f->height <= 0) return false;
    uint8_t *rgb = frame_to_rgb(f);
    size_t got = 0;
    uint8_t *png = rgb ? encode_png(rgb, f, &got) : NULL;
    bool ok = false;
    if (png) {
        FILE *fp = open_utf8(path_utf8);
        ok = fp && fwrite(png, 1, got, fp) == got;
        if (fp && fclose(fp) != 0) ok = false;
        if (!ok) fprintf(stderr, "gui: cannot write PNG %s\n", path_utf8);
    }
    free(png);
    free(rgb);
    return ok;
}
