/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * Purpose: verify portable GUI contracts and production headless event
 * transactions. */
#include "../../../platform/modules/gui/src/gui_internal.h"
#include "base/safe_alloc.h"
#include "gui/backend_contract.h"
#include "gui/draw.h"
#include <limits.h>
#include <math.h>
#include <stdio.h>
#include <string.h>
static int failures;
#define VERIFY(expr)                                                                               \
    do {                                                                                           \
        if (!(expr)) {                                                                             \
            printf("  FAIL %s:%d: %s\n", __FILE__, __LINE__, #expr);                               \
            failures++;                                                                            \
        }                                                                                          \
    } while (0)

static struct gui_window *contract_window(void)
{
    struct gui_window *w = NULL;
    struct gui_window_desc d = {.title_utf8 = "contract",
                                .width = 8,
                                .height = 6,
                                .surface = GUI_SURFACE_CPU,
                                .backend = GUI_BACKEND_HEADLESS};
    char err[128] = {0};
    if (!gui_window_open(&d, &w, err, sizeof err))
        printf("  open: %s\n", err);
    return w;
}
static void contract_geometry(void)
{
    struct gpar_geometry a = {{8, 6, 32, 192}, 1}, b = {{10, 7, 40, 280}, 1.5f};
    struct gpar_batch batch = {0};
    VERIFY(gpar_geometry_transition(&a, &b, &batch));
    VERIFY(batch.count == 2);
    VERIFY(batch.events[0].type == GUI_EV_SCALE);
    VERIFY(batch.events[1].type == GUI_EV_RESIZE);
    VERIFY(memcmp(&batch.events[0].size, &batch.events[1].size, sizeof batch.events[0].size) == 0);
    VERIFY(gpar_geometry_transition(&b, &b, &batch));
    VERIFY(batch.count == 0);
    a = b;
    a.scale = 2;
    VERIFY(gpar_geometry_transition(&b, &a, &batch));
    VERIFY(batch.count == 1);
    VERIFY(batch.events[0].type == GUI_EV_SCALE);
    a.frame.w = 0;
    VERIFY(!gpar_geometry_transition(&b, &a, &batch));
    VERIFY(batch.count == 1);
    a = b;
    a.scale = NAN;
    VERIFY(!gpar_geometry_transition(&b, &a, &batch));
    struct gpar_layout overflow = {1, 2, SIZE_MAX, SIZE_MAX};
    VERIFY(!gpar_layout_valid(&overflow, 4));
    VERIFY(gpar_physical(-2.5, 1.5f) == -4);
    VERIFY(gpar_physical((double)INFINITY, 1) == 0);
    VERIFY(gpar_dpi_scale(144) == 1.5f);
}
static void contract_text(void)
{
    const char text[] = "A\xf0\x9f\x98\x80Z";
    char out[16] = "unchanged";
    VERIFY(gpar_clip_copy(out, 0, text, 6) == 0);
    VERIFY(strcmp(out, "unchanged") == 0);
    VERIFY(gpar_clip_copy(out, 1, text, 6) == 0);
    VERIFY(out[0] == 0);
    VERIFY(gpar_clip_copy(out, 5, text, 6) == 1);
    VERIFY(strcmp(out, "A") == 0);
    VERIFY(gpar_clip_copy(out, 6, text, 6) == 5);
    VERIFY(gui_utf8_valid(out, 5));
    size_t offset = 0;
    struct gui_event event;
    VERIFY(gpar_text_next(text, 6, &offset, &event));
    VERIFY(event.text.codepoint == 'A');
    VERIFY(gpar_text_next(text, 6, &offset, &event));
    VERIFY(event.text.codepoint == 0x1f600);
}
static void contract_input(void)
{
    const uint32_t alias[] = {0xfe20, 0xff89, 0xff8d, 0xff9f, 0xff95, 0xff80, 0xffb7};
    const enum gui_key expected[] = {GUI_KEY_TAB,  GUI_KEY_TAB,   GUI_KEY_ENTER, GUI_KEY_DELETE,
                                     GUI_KEY_HOME, GUI_KEY_SPACE, GUI_KEY_7};
    for (size_t i = 0; i < sizeof alias / sizeof alias[0]; i++)
        VERIFY(gpar_lookup_key(GPAR_X11, alias[i]) == expected[i]);
    VERIFY(gpar_lookup_key(GPAR_X11, 0x123456) == GUI_KEY_NONE);
    VERIFY(gpar_lookup_key(GPAR_WIN32, 'Z') == GUI_KEY_Z);
    VERIFY(gpar_lookup_key(GPAR_COCOA, 36) == GUI_KEY_ENTER);
    VERIFY(gpar_lookup_key(GPAR_WIN32, 0x60) == GUI_KEY_0);
    VERIFY(gpar_lookup_key(GPAR_WIN32, 0x69) == GUI_KEY_9);
    VERIFY(gpar_button(GPAR_X11, 2) == 3);
    VERIFY(gpar_button(GPAR_X11, 99) == 0);
    struct gui_event e = gpar_key_event(GPAR_WIN32, 'A', 42, GUI_MOD_ALT, false, true);
    VERIFY(!e.key.repeat);
    VERIFY(e.key.scancode == 42);
    VERIFY(gpar_wheel_event(GPAR_WIN32, -120, 240, false, -50, 100, 0, &e));
    VERIFY(e.wheel.dx == -1);
    VERIFY(e.wheel.dy == 2);
    VERIFY(e.wheel.x == -50);
    VERIFY(gpar_wheel_event(GPAR_COCOA, 5, -15, true, 0, 0, 0, &e));
    VERIFY(e.wheel.dx == 0.5f);
    VERIFY(e.wheel.dy == -1.5f);
    VERIFY(!gpar_wheel_event(GPAR_X11, NAN, 0, false, 0, 0, 0, &e));
}
static void contract_clicks(void)
{
    struct gpar_click s = {0};
    struct gpar_click_policy p = {100, 4, 4};
    VERIFY(gpar_click_count(&s, &p, 100, 0, 0, 1) == 1);
    VERIFY(gpar_click_count(&s, &p, 200, 4, -4, 1) == 2);
    VERIFY(gpar_click_count(&s, &p, 201, 4, -4, 1) == 1);
    s.armed = false;
    VERIFY(gpar_click_count(&s, &p, 202, 4, -4, 1) == 1);
    VERIFY(gpar_click_count(&s, &p, 203, INT32_MAX, INT32_MIN, 1) == 1);
}
static void contract_pixels(void)
{
    uint32_t pixels[] = {0xff0000, 0x00ff00, 0x112233, 0x0000ff, 0xffffff, 0x445566};
    unsigned char output[32];
    memset(output, 0xa5, sizeof output);
    struct gpar_layout s = {3, 2, 12, 24}, d = {3, 2, 16, 32};
    struct gpar_format f = {0xff0000, 0xff00, 0xff, 4, true, false};
    struct gui_rect dirty = {1, 0, 2, 2};
    VERIFY(gpar_blit(pixels, &s, output, &d, &f, &dirty, 1));
    uint32_t got;
    memcpy(&got, output + 20, 4);
    VERIFY(got == 0xffffff);
    VERIFY(output[0] == 0xa5);
    VERIFY(output[12] == 0xa5);
    VERIFY(output[28] == 0xa5);
    f.bottom_up = true;
    VERIFY(gpar_blit(pixels, &s, output, &d, &f, NULL, 0));
    memcpy(&got, output, 4);
    VERIFY(got == 0x0000ff);
    struct gpar_row row;
    VERIFY(gpar_dirty_row(&s, &d, &f, dirty, 0, &row));
    VERIFY(row.gdi_src_y == 1);
    VERIFY(gui_dib_src_y(2, &dirty) == 0);
    f.red = 0xff00;
    VERIFY(!gpar_format_valid(&f));
    struct gui_rect clipped;
    VERIFY(gpar_clip_dirty((struct gui_rect){-1, -1, 3, 3}, 3, 2, &clipped));
    VERIFY(clipped.w == 2);
    VERIFY(clipped.h == 2);
}
static void contract_8bit(void)
{
    struct gpar_format f = {0xe0, 0x1c, 3, 1, true, false};
    uint32_t source[] = {0xff0000, 0x00ff00, 0x0000ff};
    unsigned char dest[4] = {0, 0, 0, 0xa5};
    struct gpar_layout s = {3, 1, 12, 12}, d = {3, 1, 4, 4};
    VERIFY(gpar_format_valid(&f));
    VERIFY(gpar_blit(source, &s, dest, &d, &f, NULL, 0));
    VERIFY(dest[0] == 0xe0);
    VERIFY(dest[1] == 0x1c);
    VERIFY(dest[2] == 3);
    VERIFY(dest[3] == 0xa5);
}
static void contract_public_window(void)
{
    struct gui_window *w = contract_window();
    VERIFY(w != NULL);
    if (!w)
        return;
    struct gui_event e;
    while (gui_window_wait(w, 0, &e)) {
    }
    gui_headless_set_size(w, 12, 9, 1.5f);
    VERIFY(gui_window_wait(w, 0, &e));
    VERIFY(e.type == GUI_EV_SCALE);
    VERIFY(e.size.w == 12);
    VERIFY(e.size.h == 9);
    VERIFY(e.size.scale == 1.5f);
    VERIFY(gui_window_wait(w, 0, &e));
    VERIFY(e.type == GUI_EV_RESIZE);
    int32_t width = 0, height = 0;
    float scale = 0;
    gui_window_size(w, &width, &height, &scale);
    VERIFY(width == 12);
    VERIFY(height == 9);
    VERIFY(scale == 1.5f);
    struct gui_cpu_frame frame;
    VERIFY(gui_cpu_acquire(w, &frame));
    VERIFY(frame.width == 12);
    VERIFY(frame.height == 9);
    VERIFY(frame.scale == 1.5f);
    VERIFY(gui_cpu_present(w, NULL, 0));
    gui_headless_set_size(w, 12, 9, 1.5f);
    VERIFY(!gui_window_wait(w, 0, &e));
    gui_headless_set_size(w, 13, 9, 0);
    VERIFY(gui_window_wait(w, 0, &e));
    VERIFY(e.type == GUI_EV_RESIZE);
    VERIFY(e.size.scale == 1.5f);
    gui_headless_set_size(w, 0, 0, 2);
    VERIFY(!gui_window_wait(w, 0, &e));
    const char clip[] = "A\xf0\x9f\x98\x80Z";
    char out[8];
    VERIFY(gui_clipboard_set_text(w, clip, 6));
    VERIFY(gui_clipboard_get_text(w, out, 5) == 1);
    VERIFY(strcmp(out, "A") == 0);
    VERIFY(gui_clipboard_get_text(w, out, 1) == 0);
    gui_window_close(w);
}
static void contract_ring(size_t occupancy)
{
    struct gui_window *w = contract_window();
    VERIFY(w != NULL);
    if (!w)
        return;
    struct gui_event e;
    while (gui_window_wait(w, 0, &e)) {
    }
    e = (struct gui_event){.type = GUI_EV_KEY};
    for (size_t i = 0; i < occupancy; i++)
        gui_ring_push(w, &e);
    gui_headless_set_size(w, 20, 10, 2);
    if (occupancy > 254) {
        VERIFY(w->w == 8);
        VERIFY(w->scale == 1);
    }
    size_t scales = 0, resizes = 0;
    while (gui_window_wait(w, 0, &e)) {
        if (e.type == GUI_EV_SCALE) {
            scales++;
            VERIFY(resizes == 0);
        }
        if (e.type == GUI_EV_RESIZE) {
            resizes++;
            VERIFY(scales == 1);
        }
    }
    VERIFY(scales == 1);
    VERIFY(resizes == 1);
    VERIFY(w->w == 20);
    VERIFY(w->scale == 2);
    gui_window_close(w);
}
static void contract_allocation(void)
{
    struct gui_window *w = contract_window();
    VERIFY(w != NULL);
    if (!w)
        return;
    struct gui_event e;
    while (gui_window_wait(w, 0, &e)) {
    }
    zcl_alloc_fault_fail_next("gui_framebuffer");
    gui_headless_set_size(w, 30, 20, 2);
    VERIFY(w->w == 8);
    VERIFY(w->scale == 1);
    zcl_alloc_fault_clear();
    VERIFY(gui_window_wait(w, 0, &e));
    VERIFY(e.type == GUI_EV_SCALE);
    VERIFY(gui_window_wait(w, 0, &e));
    VERIFY(e.type == GUI_EV_RESIZE);
    VERIFY(w->w == 30);
    for (size_t i = 0; i < GUI_RING_CAP; i++)
        gui_ring_push(w, &(struct gui_event){.type = GUI_EV_KEY});
    gui_headless_inject(w, &(struct gui_event){.type = GUI_EV_CLOSE});
    size_t closes = 0;
    while (gui_window_wait(w, 0, &e))
        if (e.type == GUI_EV_CLOSE)
            closes++;
    VERIFY(closes == 1);
    struct gui_cpu_frame frame;
    VERIFY(gui_cpu_acquire(w, &frame));
    struct gui_window *second = contract_window();
    VERIFY(second != NULL);
    gui_window_close(second);
    gui_window_close(w);
}
#if defined(__linux__) && defined(ZCL_TESTING)
#include "../../../platform/modules/gui/src/window_x11.h"
static unsigned contract_xlib_attempts;
static void *contract_xlib_absent(const char *name, int flags)
{
    (void)flags;
    static const char *const names[] = {"libX11.so.6", "libX11.so"};
    VERIFY(contract_xlib_attempts < 2);
    if (contract_xlib_attempts < 2)
        VERIFY(strcmp(name, names[contract_xlib_attempts]) == 0);
    contract_xlib_attempts++;
    return NULL;
}
static void *contract_xlib_no_symbol(void *lib, const char *name)
{
    (void)lib;
    (void)name;
    VERIFY(false);
    return NULL;
}
static int contract_xlib_no_close(void *lib)
{
    (void)lib;
    VERIFY(false);
    return 0;
}
static void contract_xlib_missing(void)
{
    contract_xlib_attempts = 0;
    VERIFY(!gui_x11_test_load(contract_xlib_absent, contract_xlib_no_symbol,
                               contract_xlib_no_close));
    VERIFY(contract_xlib_attempts == 2);
}
static KeySym contract_keysym(XKeyEvent *event, int index)
{
    (void)event;
    (void)index;
    return 0xff8d;
}
static int contract_lookup(XKeyEvent *event, char *bytes, int cap, KeySym *symbol,
                           XComposeStatus *status)
{
    (void)event;
    (void)bytes;
    (void)cap;
    (void)symbol;
    (void)status;
    return 0;
}
static void contract_x11_input(void)
{
    struct x11_window native = {.win = 42, .protocols = 10, .wm_delete = 11};
    struct gui_window w = {.be = &native};
    native.api.XLookupKeysym = contract_keysym;
    native.api.XLookupString = contract_lookup;
    XEvent event = {0};
    event.xkey = (XKeyEvent){.type = KeyPress, .window = 42, .keycode = 20};
    gui_x11_input(&w, &event);
    VERIFY(w.count == 1);
    VERIFY(w.ring[0].key.key == GUI_KEY_ENTER);
    VERIFY(w.ring[0].key.scancode == 20);
    gui_x11_input(&w, &event);
    VERIFY(w.ring[1].key.repeat);
    event.xfocus = (XFocusChangeEvent){
        .type = FocusOut, .window = 42, .mode = NotifyNormal, .detail = NotifyNonlinear};
    native.last_button = 1;
    gui_x11_input(&w, &event);
    VERIFY(!native.keys[20]);
    VERIFY(native.last_button == 0);
    event.xkey = (XKeyEvent){.type = KeyRelease, .window = 42, .keycode = 20};
    gui_x11_input(&w, &event);
    VERIFY(!w.ring[3].key.repeat);
    event.xbutton =
        (XButtonEvent){.type = ButtonPress, .window = 42, .button = 6, .x = -20, .y = 30};
    gui_x11_input(&w, &event);
    VERIFY(w.ring[4].wheel.dx == -1);
    VERIFY(w.ring[4].wheel.x == -20);
    event.xclient = (XClientMessageEvent){
        .type = ClientMessage, .window = 43, .message_type = 10, .format = 32};
    event.xclient.data.l[0] = 11;
    gui_x11_input(&w, &event);
    VERIFY(w.count == 5);
    for (size_t i = w.count; i < GUI_RING_CAP; i++)
        gui_ring_push(&w, &(struct gui_event){.type = GUI_EV_KEY});
    event.xclient.window = 42;
    gui_x11_input(&w, &event);
    VERIFY(w.count == GUI_RING_CAP);
    VERIFY(w.ring[GUI_RING_CAP - 1].type == GUI_EV_CLOSE);
    VERIFY(native.win == 42);
}
static void contract_x11_pixels(void)
{
    uint32_t pixels[] = {0xff0000, 0x00ff00, 0x0000ff, 0xffffff};
    unsigned char output[16];
    memset(output, 0xa5, sizeof output);
    struct gui_window w = {.fb = pixels, .fb_w = 2, .fb_h = 2};
    XImage image = {.width = 2,
                    .height = 2,
                    .data = (char *)output,
                    .byte_order = LSBFirst,
                    .bits_per_pixel = 24,
                    .bytes_per_line = 8,
                    .red_mask = 0xff0000,
                    .green_mask = 0xff00,
                    .blue_mask = 0xff};
    VERIFY(gui_x11_test_pack(&w, &image, (struct gui_rect){1, 0, 1, 2}));
    VERIFY(output[3] == 0);
    VERIFY(output[4] == 255);
    VERIFY(output[11] == 255);
    VERIFY(output[6] == 0xa5);
    VERIFY(output[14] == 0xa5);
    VERIFY(output[0] == 0xa5);
    char clip[8];
    VERIFY(gui_x11_test_clip_copy(clip, 4, "A\xf0\x9f\x98\x80", 5) == 1);
    VERIFY(strcmp(clip, "A") == 0);
}
#endif

static void contract_close_preserves_geometry(void)
{
    struct gui_window *w = contract_window();
    VERIFY(w != NULL);
    if (!w)
        return;
    struct gui_event event;
    while (gui_window_wait(w, 0, &event)) {
    }
    for (size_t i = 0; i < GUI_RING_CAP - 2; i++)
        gui_ring_push(w, &(struct gui_event){.type = GUI_EV_KEY});
    gui_headless_set_size(w, 20, 10, 2);
    VERIFY(w->count == GUI_RING_CAP);
    VERIFY(gui_headless_inject(w, &(struct gui_event){.type = GUI_EV_CLOSE}));
    size_t scales = 0, resizes = 0, closes = 0;
    while (gui_window_wait(w, 0, &event)) {
        if (event.type == GUI_EV_SCALE)
            scales++;
        if (event.type == GUI_EV_RESIZE) {
            resizes++;
            VERIFY(scales == 1);
        }
        if (event.type == GUI_EV_CLOSE)
            closes++;
    }
    VERIFY(scales == 1);
    VERIFY(resizes == 1);
    VERIFY(closes == 1);
    gui_window_close(w);
}
static void contract_gl_geometry(void)
{
    struct gui_window w = {.surface = GUI_SURFACE_GL, .w = 8, .h = 6, .scale = 1};
    zcl_alloc_fault_fail_next("gui_framebuffer");
    VERIFY(gui_geometry_apply(&w, INT16_MAX + 1, 10, 2));
    VERIFY(w.w == INT16_MAX + 1);
    VERIFY(w.h == 10);
    VERIFY(w.scale == 2);
    VERIFY(w.fb == NULL);
    VERIFY(w.count == 2);
    VERIFY(w.ring[0].type == GUI_EV_SCALE);
    VERIFY(w.ring[1].type == GUI_EV_RESIZE);
    VERIFY(zcl_alloc_fault_armed_label() != NULL);
    zcl_alloc_fault_clear();
}

#if defined(_WIN32) || (defined(__APPLE__) && defined(ZCL_TESTING))
static void contract_native_clipboard(struct gui_window *w)
{
    const char text[] = "A\xf0\x9f\x98\x80Z";
    char out[8] = "retain!";
    VERIFY(gui_clipboard_set_text(w, text, 6));
    VERIFY(gui_clipboard_get_text(w, out, 0) == 0);
    VERIFY(memcmp(out, "retain!", sizeof out) == 0);
    VERIFY(gui_clipboard_get_text(w, out, 1) == 0);
    VERIFY(out[0] == '\0');
    VERIFY(gui_clipboard_get_text(w, out, 5) == 1);
    VERIFY(strcmp(out, "A") == 0);
    VERIFY(gui_clipboard_get_text(w, out, sizeof out) == 6);
    VERIFY(strcmp(out, text) == 0);
}
#endif
#if defined(_WIN32)
#include <windows.h>
static void contract_win32_dpi(struct gui_window *w, HWND hwnd)
{
    struct gui_event event;
    while (gui_window_wait(w, 0, &event)) {}
    RECT target, client;
    VERIFY(GetWindowRect(hwnd, &target));
    target.right += 24;
    target.bottom += 18;
    UINT dpi = w->scale == 1.5f ? 192 : 144;
    SendMessageW(hwnd, WM_DPICHANGED, MAKEWPARAM(dpi, dpi), (LPARAM)&target);
    VERIFY(GetClientRect(hwnd, &client));
    VERIFY(w->count == 2);
    VERIFY(gui_window_wait(w, 0, &event));
    VERIFY(event.type == GUI_EV_SCALE);
    VERIFY(event.size.w == client.right - client.left);
    VERIFY(event.size.h == client.bottom - client.top);
    VERIFY(event.size.scale == (float)dpi / 96.0f);
    struct gui_event scale = event;
    VERIFY(gui_window_wait(w, 0, &event));
    VERIFY(event.type == GUI_EV_RESIZE);
    VERIFY(memcmp(&event.size, &scale.size, sizeof event.size) == 0);
    VERIFY(w->w == event.size.w);
    VERIFY(w->h == event.size.h);
    VERIFY(w->scale == event.size.scale);
}
static void contract_win32_click_focus(struct gui_window *w, HWND hwnd)
{
    struct gui_event event;
    while (gui_window_wait(w, 0, &event)) {}
    SendMessageW(hwnd, WM_LBUTTONDOWN, MK_LBUTTON, MAKELPARAM(8, 9));
    VERIFY(gui_window_wait(w, 0, &event));
    VERIFY(event.type == GUI_EV_MOUSE_BUTTON);
    VERIFY(event.button.clicks == 1);
    SendMessageW(hwnd, WM_KILLFOCUS, 0, 0);
    VERIFY(GetCapture() != hwnd);
    VERIFY(gui_window_wait(w, 0, &event));
    VERIFY(event.type == GUI_EV_FOCUS);
    VERIFY(!event.focus.gained);
    SendMessageW(hwnd, WM_LBUTTONDOWN, MK_LBUTTON, MAKELPARAM(8, 9));
    VERIFY(gui_window_wait(w, 0, &event));
    VERIFY(event.type == GUI_EV_MOUSE_BUTTON);
    VERIFY(event.button.clicks == 1);
    SendMessageW(hwnd, WM_LBUTTONUP, 0, MAKELPARAM(8, 9));
    SendMessageW(hwnd, WM_KILLFOCUS, 0, 0);
    while (gui_window_wait(w, 0, &event)) {}
}
static void contract_win32_messages(struct gui_window *w, HWND hwnd)
{
    struct gui_event event;
    while (gui_window_wait(w, 0, &event)) {
    }
    SendMessageW(hwnd, WM_CHAR, 0xd83d, 0);
    SendMessageW(hwnd, WM_KILLFOCUS, 0, 0);
    SendMessageW(hwnd, WM_CHAR, 0xde00, 0);
    bool combined = false, focus = false;
    while (gui_window_wait(w, 0, &event)) {
        if (event.type == GUI_EV_TEXT && event.text.codepoint == 0x1f600)
            combined = true;
        if (event.type == GUI_EV_FOCUS && !event.focus.gained)
            focus = true;
    }
    VERIFY(!combined);
    VERIFY(focus);
    SendMessageW(hwnd, WM_MOUSEWHEEL, MAKEWPARAM(0, WHEEL_DELTA), MAKELPARAM(10, 20));
    VERIFY(gui_window_wait(w, 0, &event));
    VERIFY(event.type == GUI_EV_MOUSE_WHEEL);
    VERIFY(event.wheel.dy == 1);
    SendMessageW(hwnd, WM_CLOSE, 0, 0);
    VERIFY(gui_window_wait(w, 0, &event));
    VERIFY(event.type == GUI_EV_CLOSE);
    VERIFY(IsWindow(hwnd));
}
static void contract_win32(void)
{
    struct gui_window_desc desc = {.title_utf8 = "S76 native backend fixture",
                                   .width = 80,
                                   .height = 60,
                                   .flags = GUI_WINDOW_HIDDEN,
                                   .surface = GUI_SURFACE_CPU,
                                   .backend = GUI_BACKEND_WIN32};
    struct gui_window *w = NULL;
    char err[128];
    VERIFY(gui_window_open(&desc, &w, err, sizeof err));
    if (!w)
        return;
    HWND hwnd = FindWindowW(NULL, L"S76 native backend fixture");
    VERIFY(hwnd != NULL);
    if (hwnd) {
        contract_win32_messages(w, hwnd);
        contract_win32_dpi(w, hwnd);
        contract_win32_click_focus(w, hwnd);
    }
    contract_native_clipboard(w);
    struct gui_cpu_frame frame;
    VERIFY(gui_cpu_acquire(w, &frame));
    struct gui_rect dirty = {0, 0, 2, 2};
    VERIFY(gui_cpu_present(w, &dirty, 1));
    gui_window_close(w);
}
#endif
#if defined(__APPLE__) && defined(ZCL_TESTING)
void gui_cocoa_test_focus(struct gui_window *w, bool gained);
void gui_cocoa_test_close(struct gui_window *w);
static void contract_cocoa(void)
{
    struct gui_window_desc desc = {.title_utf8 = "S76 native backend fixture",
                                   .width = 80,
                                   .height = 60,
                                   .flags = GUI_WINDOW_HIDDEN,
                                   .surface = GUI_SURFACE_CPU,
                                   .backend = GUI_BACKEND_COCOA};
    struct gui_window *w = NULL;
    char err[128];
    VERIFY(gui_window_open(&desc, &w, err, sizeof err));
    if (!w)
        return;
    contract_native_clipboard(w);
    struct gui_event event;
    while (gui_window_wait(w, 0, &event)) {
    }
    gui_cocoa_test_focus(w, false);
    VERIFY(gui_window_wait(w, 0, &event));
    VERIFY(event.type == GUI_EV_FOCUS);
    VERIFY(!event.focus.gained);
    gui_cocoa_test_focus(w, true);
    VERIFY(gui_window_wait(w, 0, &event));
    VERIFY(event.type == GUI_EV_FOCUS);
    VERIFY(event.focus.gained);
    gui_cocoa_test_close(w);
    VERIFY(gui_window_wait(w, 0, &event));
    VERIFY(event.type == GUI_EV_CLOSE);
    struct gui_cpu_frame frame;
    VERIFY(gui_cpu_acquire(w, &frame));
    VERIFY(gui_cpu_present(w, NULL, 0));
    gui_window_close(w);
}
#endif

int test_gui_backend_contract(void)
{
    failures = 0;
#if defined(_WIN32)
    contract_win32();
#endif
#if defined(__APPLE__) && defined(ZCL_TESTING)
    contract_cocoa();
#endif
#if defined(__linux__) && defined(ZCL_TESTING)
    contract_xlib_missing();
    contract_x11_input();
    contract_x11_pixels();
#endif
    contract_geometry();
    contract_text();
    contract_input();
    contract_clicks();
    contract_pixels();
    contract_8bit();
    contract_public_window();
    contract_ring(254);
    contract_ring(255);
    contract_ring(256);
    contract_allocation();
    contract_close_preserves_geometry();
    contract_gl_geometry();
    printf("  GUI backend contract: %s\n", failures ? "FAIL" : "PASS");
    return failures;
}
