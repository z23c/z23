/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: portable RGFW software-window surface, clipboard, and page-run entries behind the bounded ABI. */
#if defined(__linux__) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif

#include "presentation/presentation.h"

#include "presentation/canvas.h"
#include "presentation/model_render.h"
#include "presentation_canvas_internal.h"
#include "presentation_focus_internal.h"
#include "presentation_live_input_internal.h"
#include "presentation_form_internal.h"
#include "presentation_bitmap_internal.h"
#include "presentation_validate_internal.h"
#include "presentation_pages_internal.h"

#if defined(__linux__)
/* Not static: vendor/rgfw/RGFW.h's RGFW_XHandleClipboardSelection is an
 * external-linkage `inline` function (RGFWDEF expands to plain `inline`)
 * that calls these through the RGFW_X11_CLIPBOARD_* hook macros below.
 * Clang's -Wstatic-in-inline forbids an externally-linked inline function
 * referencing an internal-linkage symbol, so these must have external
 * linkage too even though only this translation unit calls them. */
int present_x11_clipboard_append_targets(
    void *display, unsigned long *targets, int count, int capacity);
int present_x11_clipboard_write_target(
    void *display, unsigned long requestor, unsigned long target,
    unsigned long property);
#define RGFW_X11_CLIPBOARD_APPEND_TARGETS(display, targets, count, capacity) \
    present_x11_clipboard_append_targets( \
        (display), (unsigned long *)(targets), (count), (capacity))
#define RGFW_X11_CLIPBOARD_WRITE_TARGET(display, requestor, target, property) \
    present_x11_clipboard_write_target( \
        (display), (unsigned long)(requestor), (unsigned long)(target), \
        (unsigned long)(property))
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>
#if defined(__linux__)
#include <poll.h>
#include <errno.h>
#include "platform/time_compat.h"
#endif

/* RGFW is private implementation detail. These switches keep graphics on the
 * CPU, avoid OpenGL, and on Linux dynamically load the system X11 API instead
 * of adding a link-time dependency. Windows uses Win32; macOS uses Cocoa via
 * the Objective-C runtime from ordinary C. */
#define RGFW_IMPLEMENTATION
#define RGFW_NO_API
#define RGFW_NO_IOKIT
#if defined(__linux__)
/* This private implementation unit can call libc fortified wrappers from
 * RGFW functions without giving those functions external inline linkage. */
#define RGFWDEF
#endif
#if defined(__ANDROID__)
#define XDLDEF
#endif
#if defined(__clang__)
/* RGFW has legacy numeric `_MSC_VER` probes. Never manufacture this compiler
 * identity: Apple and MinGW system headers use its presence to select MSVC
 * declarations and intrinsics, even when its value is zero. */
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wundef"
#elif defined(__GNUC__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wundef"
#endif
#if defined(__linux__)
#define RGFW_USE_XDL
#define RGFW_NO_X11_CURSOR
/* The presentation surface displays a software bitmap and never changes a
 * monitor mode, reads XRandR DPI metadata, or captures raw-input deltas.
 * Keep those optional X11 extensions out of the compile closure: ordinary
 * node/test builds must not depend on host Xrandr/XInput2 development
 * headers merely because a read-only popup exists. Core Xlib is loaded at
 * runtime by the vendored XDL layer. */
#define RGFW_NO_DPI
#define RGFW_NO_XINPUT2
#define RGFW_NO_X11_XI_PRELOAD
#define XDL_NO_GLX
#define XDL_NO_XRANDR
#endif
#include "../../../../../vendor/rgfw/RGFW.h"
#if defined(__clang__)
#pragma clang diagnostic pop
#elif defined(__GNUC__)
#pragma GCC diagnostic pop
#endif

#if defined(__linux__)
static uint8_t *present_x11_clipboard_bmp;
static size_t present_x11_clipboard_bmp_len;
static uint8_t *present_x11_clipboard_png;
static size_t present_x11_clipboard_png_len;

int present_x11_clipboard_append_targets(
    void *display_ptr, unsigned long *targets, int count, int capacity)
{
    Display *display = display_ptr;
    if (!display || !targets || count < 0 || count >= capacity ||
        (!present_x11_clipboard_bmp || !present_x11_clipboard_png))
        return count;
    targets[count++] = XInternAtom(display, "image/png", False);
    if (count >= capacity) return count;
    targets[count++] = XInternAtom(display, "image/bmp", False);
    return count;
}

int present_x11_clipboard_write_target(
    void *display_ptr, unsigned long requestor_value,
    unsigned long target_value, unsigned long property_value)
{
    Display *display = display_ptr;
    Atom target = (Atom)target_value;
    Atom image_png = display
        ? XInternAtom(display, "image/png", False) : None;
    Atom image_bmp = display
        ? XInternAtom(display, "image/bmp", False) : None;
    const uint8_t *data = target == image_png
        ? present_x11_clipboard_png
        : (target == image_bmp ? present_x11_clipboard_bmp : NULL);
    size_t data_len = target == image_png
        ? present_x11_clipboard_png_len : present_x11_clipboard_bmp_len;
    if (!display || !data || data_len > INT_MAX)
        return 0;
    (void)XChangeProperty(
        display, (Window)requestor_value, (Atom)property_value,
        target, 8, PropModeReplace, data, (int)data_len);
    return 1;
}
#endif

#if defined(_WIN32)
static bool present_clipboard_write_win32(
    const struct zcl_present_window_v1 *page, uint8_t *png, size_t png_len)
{
    uint8_t *bmp = NULL;
    size_t bmp_len = 0;
    if (!present_bmp_encode(page, &bmp, &bmp_len)) {
        free(png);
        return false;
    }
    if (bmp_len <= 14u || !OpenClipboard(_RGFW->root->src.window)) {
        free(bmp);
        free(png);
        return false;
    }
    HGLOBAL storage = GlobalAlloc(GMEM_MOVEABLE, bmp_len - 14u);
    void *destination = storage ? GlobalLock(storage) : NULL;
    if (!destination) {
        if (storage) GlobalFree(storage);
        CloseClipboard();
        free(bmp);
        free(png);
        return false;
    }
    memcpy(destination, bmp + 14u, bmp_len - 14u);
    GlobalUnlock(storage);
    EmptyClipboard();
    bool dib_ok = SetClipboardData(CF_DIB, storage) != NULL;
    if (!dib_ok) GlobalFree(storage);
    HGLOBAL png_storage = GlobalAlloc(GMEM_MOVEABLE, png_len);
    void *png_destination = png_storage ? GlobalLock(png_storage) : NULL;
    bool png_ok = false;
    if (png_destination) {
        memcpy(png_destination, png, png_len);
        GlobalUnlock(png_storage);
        UINT png_format = RegisterClipboardFormatA("PNG");
        png_ok = png_format != 0u &&
                 SetClipboardData(png_format, png_storage) != NULL;
    }
    if (!png_ok && png_storage) GlobalFree(png_storage);
    CloseClipboard();
    free(bmp);
    free(png);
    return dib_ok || png_ok;
}
#elif defined(__APPLE__)
static bool present_clipboard_write_apple(
    const struct zcl_present_window_v1 *page, uint8_t *png, size_t png_len)
{
    (void)page;
    id pasteboard = NSPasteboard_generalPasteboard();
    NSPasteboardType types[] = {"public.png", NULL};
    NSPasteBoard_declareTypes(pasteboard, types, 1u, NULL);
    id data = ((id (*)(id, SEL, const void *, NSUInteger))objc_msgSend)(
        (id)objc_getClass("NSData"),
        sel_registerName("dataWithBytes:length:"), png,
        (NSUInteger)png_len);
    bool ok = data && ((bool (*)(id, SEL, id, id))objc_msgSend)(
        pasteboard, sel_registerName("setData:forType:"), data,
        NSString_stringWithUTF8String("public.png"));
    free(png);
    return ok;
}
#elif defined(__linux__)
static bool present_clipboard_write_x11(
    const struct zcl_present_window_v1 *page, uint8_t *png, size_t png_len)
{
    uint8_t *bmp = NULL;
    size_t bmp_len = 0;
    if (!present_bmp_encode(page, &bmp, &bmp_len)) {
        free(png);
        return false;
    }
    Display *display = (Display *)RGFW_getDisplay_X11();
    if (!display || !_RGFW || !_RGFW->helperWindow) {
        free(bmp);
        free(png);
        return false;
    }
    free(present_x11_clipboard_bmp);
    present_x11_clipboard_bmp = bmp;
    present_x11_clipboard_bmp_len = bmp_len;
    free(present_x11_clipboard_png);
    present_x11_clipboard_png = png;
    present_x11_clipboard_png_len = png_len;
    Atom clipboard = XInternAtom(display, "CLIPBOARD", False);
    XSetSelectionOwner(display, clipboard, _RGFW->helperWindow, CurrentTime);
    XFlush(display);
    return XGetSelectionOwner(display, clipboard) == _RGFW->helperWindow;
}
#endif

bool present_clipboard_write_image(
    const struct zcl_present_window_v1 *page)
{
    uint8_t *png = NULL;
    size_t png_len = 0;
    if (!present_png_encode(page, &png, &png_len)) return false;
#if defined(_WIN32)
    return present_clipboard_write_win32(page, png, png_len);
#elif defined(__APPLE__)
    return present_clipboard_write_apple(page, png, png_len);
#elif defined(__linux__)
    return present_clipboard_write_x11(page, png, png_len);
#else
    free(png);
    return false;
#endif
}

const char *zcl_present_backend_name(void)
{
    return "rgfw-1.8.1-software";
}

const char *zcl_present_platform_name(void)
{
#if defined(_WIN32)
    return "win32";
#elif defined(__APPLE__)
    return "cocoa";
#elif defined(__linux__)
    return "x11-dynamic";
#else
    return "unsupported";
#endif
}

static uint8_t *present_overlay_pixels(
    const struct zcl_present_window_v1 *page,
    const struct zcl_present_window_form_v1 *form,
    const struct zcl_present_window_canvas_v1 *canvas,
    const struct zcl_present_window_hover_v1 *hover,
    uint32_t focused_control, uint32_t hover_index, bool required_invalid)
{
    uint8_t *overlay_pixels = NULL;
    uint64_t bytes = (uint64_t)page->width * page->height *
                     (uint32_t)page->pixel_format;
    if (bytes == 0 || bytes > SIZE_MAX) return NULL;
    overlay_pixels = malloc((size_t)bytes); // raw-alloc-ok:standalone-presentation-package
    if (!overlay_pixels) return NULL;
    memcpy(overlay_pixels, page->pixels, (size_t)bytes);
    if (form)
        zcl_present_form_draw_state_internal(
            overlay_pixels, (size_t)bytes, form, focused_control,
            required_invalid);
    else if (canvas)
        zcl_present_canvas_draw_state_internal(
            overlay_pixels, (size_t)bytes, canvas, focused_control);
    else
        present_hover_draw(overlay_pixels, (size_t)bytes, page, hover,
                           hover_index);
    return overlay_pixels;
}

static uint8_t *present_owned_replacement(
    const struct zcl_present_window_v1 *page, uint8_t *overlay_pixels)
{
    uint8_t *replacement_pixels = overlay_pixels;
    uint64_t bytes = (uint64_t)page->width * page->height *
                     (uint32_t)page->pixel_format;
    if (replacement_pixels) return replacement_pixels;
    if (bytes == 0 || bytes > SIZE_MAX) return NULL;
    replacement_pixels = malloc((size_t)bytes); // raw-alloc-ok:standalone-presentation-package
    if (!replacement_pixels) return NULL;
    memcpy(replacement_pixels, page->pixels, (size_t)bytes);
    return replacement_pixels;
}

static bool present_scaled_replacement(
    const struct zcl_present_window_v1 *page, i32 width, i32 height,
    uint8_t *overlay_pixels, uint8_t **replacement)
{
    bool scaled = present_scale_bitmap(page, width, height, replacement);
    free(overlay_pixels);
    return scaled;
}

static bool present_action_focus(
    const struct zcl_present_window_form_v1 *form,
    const struct zcl_present_window_canvas_v1 *canvas,
    uint32_t action_count, uint32_t focused_control,
    uint32_t *focused_action)
{
    bool action_focused = action_count > 0;
    *focused_action = focused_control;
    if (form) {
        action_focused = focused_control >= form->field_count;
        *focused_action = action_focused
            ? focused_control - form->field_count : UINT32_MAX;
    } else if (canvas) {
        action_focused = focused_control > 0;
        *focused_action = action_focused
            ? focused_control - 1u : UINT32_MAX;
    }
    return action_focused;
}

static bool present_swap_surface(
    RGFW_window *window, const struct zcl_present_window_v1 *page,
    i32 width, i32 height, bool owned, uint8_t *replacement_pixels,
    uint32_t action_count, uint32_t focused_control,
    const struct zcl_present_window_form_v1 *form,
    const struct zcl_present_window_canvas_v1 *canvas,
    RGFW_surface **surface, uint8_t **scaled_pixels)
{
    uint8_t *pixels = owned ? replacement_pixels
        : (uint8_t *)(uintptr_t)page->pixels;
    uint32_t focused_action = 0;
    if (present_action_focus(form, canvas, action_count, focused_control,
                             &focused_action))
        zcl_present_draw_action_focus_internal(
            page, pixels, (uint32_t)width, (uint32_t)height,
            action_count, focused_action);
    RGFW_surface *replacement = RGFW_window_createSurface(
        window, pixels, width, height,
        page->pixel_format == ZCL_PRESENT_RGB8
            ? RGFW_formatRGB8 : RGFW_formatRGBA8);
    if (!replacement) {
        free(replacement_pixels);
        return false;
    }
    if (*surface) RGFW_surface_free(*surface);
    free(*scaled_pixels);
    *surface = replacement;
    *scaled_pixels = replacement_pixels;
    return true;
}

bool present_replace_surface(
    RGFW_window *window, const struct zcl_present_window_v1 *page,
    i32 width, i32 height, RGFW_surface **surface,
    uint8_t **scaled_pixels, uint32_t action_count,
    uint32_t focused_control,
    const struct zcl_present_window_form_v1 *form,
    const struct zcl_present_window_canvas_v1 *canvas,
    const struct zcl_present_window_hover_v1 *hover,
    uint32_t hover_index,
    bool required_invalid)
{
    uint8_t *replacement_pixels = NULL;
    bool scaled = width != (i32)page->width || height != (i32)page->height;
    bool owned = scaled || action_count > 0 || form || canvas || hover;
    uint8_t *overlay_pixels = NULL;
    struct zcl_present_window_v1 overlay_page = *page;
    if (form || canvas || hover) {
        overlay_pixels = present_overlay_pixels(
            page, form, canvas, hover, focused_control, hover_index,
            required_invalid);
        if (!overlay_pixels) return false;
        overlay_page.pixels = overlay_pixels;
        page = &overlay_page;
    }
    if (scaled) {
        if (!present_scaled_replacement(page, width, height,
                                        overlay_pixels, &replacement_pixels))
            return false;
    } else if (owned) {
        replacement_pixels = present_owned_replacement(page, overlay_pixels);
        if (!replacement_pixels) return false;
    }
    return present_swap_surface(window, page, width, height, owned,
                                replacement_pixels, action_count,
                                focused_control, form, canvas, surface,
                                scaled_pixels);
}

#if defined(ZCL_TESTING)
#include "presentation_live_test_internal.h"
#endif

bool present_redraw(
    RGFW_window *window, const struct zcl_present_window_v1 *page,
    RGFW_surface **surface, uint8_t **scaled_pixels,
    uint32_t action_count, uint32_t focused_control,
    const struct zcl_present_window_form_v1 *form,
    const struct zcl_present_window_canvas_v1 *canvas,
    const struct zcl_present_window_hover_v1 *hover,
    uint32_t hover_index,
    bool required_invalid)
{
#if defined(ZCL_TESTING)
    if (present_test_fail_redraw) { present_test_fail_redraw = false; return false; }
#endif
    i32 width = 0, height = 0;
    (void)RGFW_window_getSize(window, &width, &height);
    if (!present_replace_surface(
            window, page, width, height, surface, scaled_pixels,
            action_count, focused_control, form, canvas, hover, hover_index,
            required_invalid))
        return false;
    RGFW_window_blitSurface(window, *surface);
    return true;
}

static bool present_copy_feedback_bad_args(
    RGFW_window *window, const struct zcl_present_window_v1 *page,
    const struct zcl_present_window_copy_v1 *copy,
    RGFW_surface **surface, uint8_t *scaled_pixels)
{
    return !window || !page || !copy || !surface || !*surface ||
        !scaled_pixels || page->pixel_format != ZCL_PRESENT_RGB8;
}

bool present_show_copy_feedback(
    RGFW_window *window, const struct zcl_present_window_v1 *page,
    const struct zcl_present_window_copy_v1 *copy,
    RGFW_surface **surface, uint8_t *scaled_pixels)
{
    if (present_copy_feedback_bad_args(window, page, copy, surface,
                                       scaled_pixels))
        return false;
    i32 width = 0, height = 0;
    (void)RGFW_window_getSize(window, &width, &height);
    if (width <= 0 || height <= 0) return false;
    uint32_t draw_width = (uint32_t)width;
    uint32_t draw_height = (uint32_t)((uint64_t)draw_width * page->height /
                                      page->width);
    if (draw_height > (uint32_t)height) {
        draw_height = (uint32_t)height;
        draw_width = (uint32_t)((uint64_t)draw_height * page->width /
                                page->height);
    }
    uint32_t x0 = ((uint32_t)width - draw_width) / 2u;
    uint32_t y0 = ((uint32_t)height - draw_height) / 2u;
    uint32_t left = x0 + (uint32_t)((uint64_t)copy->left * draw_width /
                                    page->width);
    uint32_t top = y0 + (uint32_t)((uint64_t)copy->top * draw_height /
                                   page->height);
    uint32_t right = x0 + (uint32_t)((uint64_t)copy->right * draw_width /
                                     page->width);
    uint32_t bottom = y0 + (uint32_t)((uint64_t)copy->bottom * draw_height /
                                      page->height);
    if (right <= left || bottom <= top) return false;
    struct zcl_present_canvas canvas;
    if (!zcl_present_canvas_init(
            &canvas, scaled_pixels, (size_t)(uint32_t)width *
                                      (uint32_t)height * 3u,
            (uint32_t)width, (uint32_t)height))
        return false;
    const struct zcl_present_color bright = {72, 240, 197};
    const struct zcl_present_color deep = {8, 66, 63};
    const struct zcl_present_color white = {255, 255, 255};
    zcl_present_canvas_fill_vertical_gradient(
        &canvas, (int32_t)left, (int32_t)top,
        right - left, bottom - top, bright, deep);
    zcl_present_canvas_stroke_rect(
        &canvas, (int32_t)left, (int32_t)top,
        right - left, bottom - top, 2u, white);
    uint32_t font_size = (uint32_t)((uint64_t)17u * draw_height /
                                    page->height);
    if (font_size < 12u) font_size = 12u;
    if (font_size > 24u) font_size = 24u;
    zcl_present_canvas_text_strong(
        &canvas, (int32_t)left + (int32_t)((right - left) / 8u),
        (int32_t)top + (int32_t)((bottom - top) / 5u),
        "COPIED!  PASTE NOW", 18u, font_size, white);
    RGFW_surface *replacement = RGFW_window_createSurface(
        window, scaled_pixels, width, height, RGFW_formatRGB8);
    if (!replacement) return false;
    RGFW_surface_free(*surface);
    *surface = replacement;
    RGFW_window_blitSurface(window, *surface);
    return true;
}

#if defined(_WIN32) || defined(__APPLE__) || defined(__linux__)

#if defined(ZCL_TESTING)
bool zcl_present_test_form_paste(struct zcl_present_window_form_field_v1 *field)
{
    if (!field) return false;
    struct zcl_present_window_form_v1 form = {.struct_size = sizeof(form),
        .abi_version = ZCL_PRESENT_ABI_V1, .field_count = 1};
    form.fields[0] = *field;
    struct present_pages_run run = {.form = &form, .focused_control = 0};
    RGFW_event event = {0}; event.type = RGFW_keyPressed; event.key.value = RGFW_v;
#if defined(__APPLE__)
    event.key.mod = RGFW_modSuper;
#else
    event.key.mod = RGFW_modControl;
#endif
    bool changed = present_pages_form_edit(&run, &event);
    *field = form.fields[0]; return changed;
}
#endif

void present_pages_plain_key(struct present_pages_run *run,
    const RGFW_event *event)
{
    if (event->key.value == RGFW_q)
        RGFW_window_setShouldClose(run->window, RGFW_TRUE);
    if (event->key.value == RGFW_c) {
        if (run->copy) {
            present_pages_copy_image(run);
        } else if (run->request->copy_text) {
            size_t copy_len = strlen(run->request->copy_text);
            /* RGFW's text capacity includes the terminator (X11/Wayland
             * copy capacity-1 bytes; Windows needs room for its wide NUL). */
            RGFW_writeClipboard(run->request->copy_text, (u32)(copy_len + 1u));
#if defined(ZCL_TESTING)
            present_test_copy_readback(run->request->copy_text, copy_len);
#endif
        }
    }
    present_pages_number_keys(run, event);
}

bool present_pages_poll_event(RGFW_window *window, RGFW_event *event)
{
#if defined(ZCL_TESTING)
    if (present_test_cursor < present_test_count) return present_test_key(window, event);
#endif
    return RGFW_window_checkEvent(window, event);
}

#endif

static bool present_run_pages_actions(
    const struct zcl_present_window_pages_v1 *pages,
    uint32_t action_count,
    struct zcl_present_window_form_v1 *form,
    struct zcl_present_window_canvas_v1 *canvas,
    const struct zcl_present_window_hover_v1 *hovers,
    bool hovers_first_page_only,
    uint32_t initial_page,
    const struct zcl_present_window_copy_v1 *copy,
    zcl_present_window_ready_fn ready,
    void *ready_context,
    const struct zcl_present_window_live_view_v1 *live,
    struct zcl_present_window_event_v1 *result,
    char *error, size_t error_cap)
{
#if defined(ZCL_TESTING)
    present_test_copy_matches = false;
#endif
    if (!result || action_count > ZCL_PRESENT_WINDOW_ACTIONS_MAX)
        return present_error(error, error_cap,
                             "presentation action event is invalid");
    *result = (struct zcl_present_window_event_v1){
        .struct_size = sizeof(*result),
        .abi_version = ZCL_PRESENT_ABI_V1,
        .outcome = ZCL_PRESENT_WINDOW_DISMISSED,
        .action_index = UINT32_MAX,
    };
    if (!present_pages_validate(pages, error, error_cap))
        return false;
    const char *problem = present_pages_problem(
        pages, action_count, form, canvas, hovers, hovers_first_page_only,
        initial_page, copy, live, error, error_cap);
    if (problem) return present_error(error, error_cap, problem);
#if !defined(_WIN32) && !defined(__APPLE__) && !defined(__linux__)
    return present_error(error, error_cap,
                         "native presentation is unsupported on this platform");
#else
    struct present_pages_run run = {
        .pages = pages,
        .action_count = action_count,
        .form = form,
        .canvas = canvas,
        .hovers = hovers,
        .hovers_first_page_only = hovers_first_page_only,
        .copy = copy,
        .live = live,
        .result = result,
        .request = &pages->pages[initial_page],
        .hover = hovers ? &hovers[initial_page] : NULL,
        .current_page = initial_page,
    };
    problem = present_pages_open(&run);
    if (problem) return present_error(error, error_cap, problem);
    if (ready) ready(ready_context);
    present_pages_loop(&run);
    RGFW_surface_free(run.surface);
    free(run.scaled_pixels);
    present_live_window_close(run.window);
#if defined(ZCL_TESTING)
    present_test_final_event = *result;
#endif
    if (run.redraw_failed)
        return present_error(error, error_cap, "live presentation redraw failed");
    if (error && error_cap > 0) error[0] = '\0';
    return true;
#endif
}

bool zcl_present_window_run_pages_actions_v1(
    const struct zcl_present_window_pages_v1 *pages,
    uint32_t action_count,
    zcl_present_window_ready_fn ready,
    void *ready_context,
    struct zcl_present_window_event_v1 *result,
    char *error, size_t error_cap)
{
    return present_run_pages_actions(
        pages, action_count, NULL, NULL, NULL, false, 0u, NULL,
        ready, ready_context, NULL,
        result, error, error_cap);
}

bool zcl_present_window_run_pages_form_actions_v1(
    const struct zcl_present_window_pages_v1 *pages,
    uint32_t action_count,
    struct zcl_present_window_form_v1 *form,
    zcl_present_window_ready_fn ready,
    void *ready_context,
    struct zcl_present_window_event_v1 *result,
    char *error, size_t error_cap)
{
    return present_run_pages_actions(
        pages, action_count, form, NULL, NULL, false, 0u, NULL,
        ready, ready_context, NULL,
        result, error, error_cap);
}

bool zcl_present_window_run_live_form_v1(
    const struct zcl_present_window_pages_v1 *pages,
    struct zcl_present_window_form_v1 *form,
    const struct zcl_present_window_live_form_v1 *live,
    char *error, size_t error_cap)
{
    if (!live || !live->update)
        return present_error(error, error_cap, "presentation live form owner is required");
    struct zcl_present_window_event_v1 event;
    const struct zcl_present_window_live_view_v1 owner = { .owner = *live };
    return present_run_pages_actions(pages, 2u, form, NULL, NULL, false,
        0u, NULL, NULL, NULL, &owner, &event, error, error_cap);
}

bool zcl_present_window_run_live_view_v1(
    const struct zcl_present_window_pages_v1 *pages, uint32_t action_count,
    const struct zcl_present_window_live_view_v1 *live,
    char *error, size_t error_cap)
{
    if (!live || !live->owner.update || !live->input || !pages || pages->page_count != 1)
        return present_error(error, error_cap, "presentation live view owner and one page required");
    struct zcl_present_window_event_v1 event;
    return present_run_pages_actions(pages, action_count, NULL, NULL, NULL, false,
        0u, NULL, NULL, NULL, live, &event, error, error_cap);
}

bool zcl_present_window_run_pages_canvas_actions_v1(
    const struct zcl_present_window_pages_v1 *pages,
    uint32_t action_count,
    struct zcl_present_window_canvas_v1 *canvas,
    zcl_present_window_ready_fn ready,
    void *ready_context,
    struct zcl_present_window_event_v1 *result,
    char *error, size_t error_cap)
{
    return present_run_pages_actions(
        pages, action_count, NULL, canvas, NULL, false, 0u, NULL, ready,
        ready_context, NULL, result, error, error_cap);
}

bool zcl_present_window_run_actions_v1(
    const struct zcl_present_window_v1 *request,
    uint32_t action_count,
    zcl_present_window_ready_fn ready,
    void *ready_context,
    struct zcl_present_window_event_v1 *result,
    char *error, size_t error_cap)
{
    struct zcl_present_window_pages_v1 pages = {
        .struct_size = sizeof(pages),
        .abi_version = ZCL_PRESENT_ABI_V1,
        .pages = request,
        .page_count = 1,
    };
    return zcl_present_window_run_pages_actions_v1(
        &pages, action_count, ready, ready_context,
        result, error, error_cap);
}

bool zcl_present_window_run_v1(
    const struct zcl_present_window_v1 *request,
    char *error, size_t error_cap)
{
    struct zcl_present_window_event_v1 event;
    return zcl_present_window_run_actions_v1(
        request, 0, NULL, NULL, &event, error, error_cap);
}

bool zcl_present_window_run_pages_first_hover_v1(
    const struct zcl_present_window_pages_v1 *pages,
    const struct zcl_present_window_hover_v1 *hover,
    char *error, size_t error_cap)
{
    struct zcl_present_window_event_v1 event;
    return present_run_pages_actions(
        pages, 0, NULL, NULL, hover, true, 0u, NULL, NULL, NULL,
        NULL, &event, error, error_cap);
}

bool zcl_present_window_run_pages_hover_v1(
    const struct zcl_present_window_pages_v1 *pages,
    const struct zcl_present_window_hover_v1 *hovers,
    uint32_t initial_page, char *error, size_t error_cap)
{
    struct zcl_present_window_event_v1 event;
    return present_run_pages_actions(
        pages, 0, NULL, NULL, hovers, false, initial_page, NULL,
        NULL, NULL,
        NULL, &event, error, error_cap);
}

bool zcl_present_window_run_pages_hover_copy_v1(
    const struct zcl_present_window_pages_v1 *pages,
    const struct zcl_present_window_hover_v1 *hovers,
    const struct zcl_present_window_copy_v1 *copy,
    uint32_t initial_page, char *error, size_t error_cap)
{
    struct zcl_present_window_event_v1 event;
    return present_run_pages_actions(
        pages, 0, NULL, NULL, hovers, false, initial_page, copy,
        NULL, NULL, NULL, &event, error, error_cap);
}
