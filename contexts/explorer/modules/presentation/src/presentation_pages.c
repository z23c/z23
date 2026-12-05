/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: native pages-window session loop for the bounded presentation ABI. */
#if defined(__linux__) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif

/* Native layout only. presentation.c owns RGFW_IMPLEMENTATION. */
#define RGFW_NATIVE
#define RGFW_NO_API
#define RGFW_NO_IOKIT
#define RGFWDEF extern
#if defined(__ANDROID__)
#define XDLDEF
#endif
#if defined(__clang__)
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wundef"
#elif defined(__GNUC__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wundef"
#endif
#if defined(__linux__)
#define RGFW_USE_XDL
#define RGFW_NO_X11_CURSOR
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

#include "presentation_pages_native.h"

#include "presentation/presentation.h"
#include "presentation_form_internal.h"
#include "presentation_live_input_internal.h"
#include "presentation_pages_internal.h"
#include "presentation_validate_internal.h"

#include <limits.h>
#include <stdlib.h>
#include <string.h>
#if defined(__linux__)
#include <errno.h>
#include <poll.h>
#include <unistd.h>
#include "platform/time_compat.h"
#endif
#if defined(__linux__)
static void present_set_linux_desktop_identity(RGFW_window *window)
{
    Display *display = (Display *)RGFW_getDisplay_X11();
    if (!display || !window || !window->src.window) return;

    const unsigned char *app_id =
        (const unsigned char *)ZCL_PRESENT_APPLICATION_ID;
    int app_id_len = (int)strlen(ZCL_PRESENT_APPLICATION_ID);
    Atom utf8 = XInternAtom(display, "UTF8_STRING", False);
    static const char *const identity_properties[] = {
        "_KDE_NET_WM_DESKTOP_FILE",
        "_GTK_APPLICATION_ID",
    };
    for (size_t i = 0; i < sizeof(identity_properties) /
                            sizeof(identity_properties[0]); i++) {
        Atom property = XInternAtom(display, identity_properties[i], False);
        (void)XChangeProperty(display, window->src.window, property, utf8, 8,
                              PropModeReplace, app_id, app_id_len);
    }
    unsigned long process_id = (unsigned long)getpid();
    Atom pid_property = XInternAtom(display, "_NET_WM_PID", False);
    Atom cardinal = XInternAtom(display, "CARDINAL", False);
    (void)XChangeProperty(display, window->src.window, pid_property, cardinal,
                          32, PropModeReplace,
                          (const unsigned char *)&process_id, 1);
    XFlush(display);
}
#endif

static bool present_live_pump(
    const struct zcl_present_window_live_view_v1 *live, uint32_t action_count,
    RGFW_window *window, const struct zcl_present_window_v1 *page,
    RGFW_surface **surface, uint8_t **scaled_pixels,
    struct zcl_present_window_form_v1 *form, uint32_t focus,
    bool required_invalid, struct zcl_present_window_event_v1 *event,
    bool paint, bool close_requested)
{
    if (!live) return true;
    bool redraw = false, close = false;
    live->owner.update(live->owner.context, event, close_requested, &redraw, &close);
    if (redraw) RGFW_window_setName(window, page->title ? page->title : "ZClassic23");
    if (redraw && paint &&
        !present_redraw(window, page, surface, scaled_pixels, action_count,
            focus, form, NULL, NULL, UINT32_MAX, required_invalid)) {
        event->outcome = ZCL_PRESENT_WINDOW_DISMISSED;
        event->action_index = UINT32_MAX;
        RGFW_window_setShouldClose(window, RGFW_TRUE);
        return false;
    }
    RGFW_window_setShouldClose(window, close);
    if (!close) {
        event->outcome = ZCL_PRESENT_WINDOW_DISMISSED;
        event->action_index = UINT32_MAX;
    }
    return true;
}

#if defined(_WIN32) || defined(__APPLE__) || defined(__linux__)
/* The one rule for ending a pages window: a static window keeps RGFW's answer. */
static bool present_pages_closing(struct present_pages_run *run)
{
    return run->live ? run->window->internal.shouldClose != RGFW_FALSE
                     : RGFW_window_shouldClose(run->window);
}
/* In a live window the exit key is one close request per press, never a
 * verdict: the first press after a release raises the flag once; a repeat or a
 * held key raises nothing; the release or a focus loss rearms the key. */
static void present_live_exit_key(struct present_pages_run *run, const RGFW_event *event)
{
    bool exit = event->type == RGFW_keyPressed || event->type == RGFW_keyReleased ?
        event->key.value == RGFW_window_getExitKey(run->window) : false;
    if (event->type == RGFW_focusOut || (exit && event->type == RGFW_keyReleased))
        run->exit_down = false;
    else if (exit && !run->exit_down) {
        run->exit_down = true;
        RGFW_window_setShouldClose(run->window, RGFW_TRUE);
    }
}

const char *present_pages_open(struct present_pages_run *run)
{
    const struct zcl_present_window_v1 *request = run->request;
#if defined(__linux__)
    const char *display = getenv("DISPLAY");
    if (!display || !display[0])
        return "cannot open the desktop display (DISPLAY is unset)";
#endif
    const char *title = request->title && request->title[0]
        ? request->title : "ZClassic23";
    /* Keep the native window identity stable across QR, graph, Metaverse, and
     * ZCode content. Linux desktop shells match this WM_CLASS to the bundled
     * desktop entry; Win32 uses it as the grouping class. */
    if (RGFW_init() < 0)
        return "native window initialization failed";
    RGFW_setClassName(ZCL_PRESENT_APPLICATION_ID);
    RGFW_setXInstName(ZCL_PRESENT_APPLICATION_ID);
    RGFW_windowFlags flags = (RGFW_windowFlags)(
        RGFW_windowCenter | RGFW_windowFocusOnShow);
    run->window = RGFW_createWindow(
        title, 0, 0, (i32)request->width, (i32)request->height, flags);
    if (!run->window)
        return "native window creation failed";
    RGFW_window_setMinSize(run->window, 260, 300);

#if defined(__linux__)
    present_set_linux_desktop_identity(run->window);
#endif

    if (request->icon_rgba) {
        (void)RGFW_window_setIcon(
            run->window, (u8 *)(uintptr_t)request->icon_rgba,
            (i32)request->icon_width, (i32)request->icon_height,
            RGFW_formatRGBA8);
    }
    run->focused_control = present_pages_initial_focus(run->form, run->live);
    run->hover_index = (run->hover && !run->hovers_first_page_only)
        ? run->hover->item_count - 1u : UINT32_MAX;
    run->required_invalid = false;
    if (!present_replace_surface(run->window, request,
                                 (i32)request->width,
                                 (i32)request->height,
                                 &run->surface, &run->scaled_pixels,
                                 run->action_count, run->focused_control,
                                 run->form, run->canvas, run->hover,
                                 run->hover_index, run->required_invalid)) {
        present_live_window_close(run->window);
        return "native bitmap surface creation failed";
    }

    RGFW_window_setExitKey(run->window, RGFW_escape);
    RGFW_window_blitSurface(run->window, run->surface);
    return NULL;
}

static bool present_pages_redraw(struct present_pages_run *run,
    uint32_t focus, uint32_t hover_index)
{
    return present_redraw(run->window, run->request, &run->surface,
                          &run->scaled_pixels, run->action_count, focus,
                          run->form, run->canvas, run->hover, hover_index,
                          run->required_invalid);
}

static void present_pages_pump(struct present_pages_run *run, bool paint)
{
    if (!present_live_pump(run->live, run->action_count, run->window,
                      run->request, &run->surface, &run->scaled_pixels,
                      run->form, run->focused_control, run->required_invalid,
                      run->result, paint, present_pages_closing(run)))
        run->redraw_failed = true;
}

static void present_pages_finish(struct present_pages_run *run, uint32_t action)
{
    run->result->outcome = ZCL_PRESENT_WINDOW_ACTION;
    run->result->action_index = action;
    if (run->live)
        present_pages_pump(run, true);
    else
        RGFW_window_setShouldClose(run->window, RGFW_TRUE);
}

void present_pages_copy_image(struct present_pages_run *run)
{
    bool copied = present_clipboard_write_image(run->request);
    RGFW_window_setName(
        run->window, copied ? "Z23 C23 Growth — Image copied"
                            : "Z23 C23 Growth — Copy unavailable");
    if (copied)
        (void)present_show_copy_feedback(
            run->window, run->request, run->copy, &run->surface,
            run->scaled_pixels);
}

static void present_pages_action_click(struct present_pages_run *run,
    uint32_t action)
{
    if (run->form && action == 1u &&
        !zcl_present_form_required_complete_internal(run->form)) {
        run->required_invalid = true;
        run->focused_control = run->form->field_count + action;
        (void)present_pages_redraw(run, run->focused_control,
                                   run->hover_index);
    } else {
        present_pages_finish(run, action);
    }
}

static void present_pages_canvas_click(struct present_pages_run *run,
    i32 window_width, i32 window_height, i32 mouse_x, i32 mouse_y)
{
    uint32_t point_x = 0, point_y = 0;
    if (!zcl_present_window_canvas_point_at_v1(
            run->request->width, run->request->height,
            window_width, window_height, mouse_x, mouse_y,
            &point_x, &point_y))
        return;
    struct zcl_present_window_canvas_point_v1 *point =
        &run->canvas->points[run->canvas->editable_index];
    point->x = point_x;
    point->y = point_y;
    run->focused_control = 0;
    (void)present_pages_redraw(run, run->focused_control, run->hover_index);
}

static void present_pages_pointer(struct present_pages_run *run,
    const RGFW_event *event)
{
    i32 window_width = 0, window_height = 0;
    i32 mouse_x = 0, mouse_y = 0;
    uint32_t action = UINT32_MAX;
    if (event->type != RGFW_mouseButtonPressed ||
        event->button.value != RGFW_mouseLeft)
        return;
    (void)RGFW_window_getSize(run->window, &window_width, &window_height);
    bool has_mouse = RGFW_window_getMouse(run->window, &mouse_x, &mouse_y);
    if (has_mouse && run->copy && zcl_present_window_copy_at_v1(
            run->copy, run->request->width, run->request->height,
            window_width, window_height, mouse_x, mouse_y)) {
        present_pages_copy_image(run);
    } else if (has_mouse &&
        zcl_present_window_action_at_v1(
            run->request->width, run->request->height,
            window_width, window_height, mouse_x, mouse_y,
            run->action_count, &action)) {
        present_pages_action_click(run, action);
    } else if (run->canvas) {
        present_pages_canvas_click(run, window_width, window_height,
                                   mouse_x, mouse_y);
    }
}

static bool present_pages_hover_live(const struct present_pages_run *run)
{
    return run->hover &&
           (!run->hovers_first_page_only || run->current_page == 0u);
}

static void present_pages_hover_scroll(struct present_pages_run *run,
    const RGFW_event *event)
{
    bool absolute = false;
    uint32_t next_hover = run->hover_index;
    if (!run->hover || run->hovers_first_page_only) return;
    if (event->type != RGFW_mouseScroll && event->type != RGFW_keyPressed)
        return;
    int32_t step = present_live_hover_step(event, run->hover->item_count,
                                            &absolute, &next_hover);
    bool moved = absolute || (step != 0 &&
        zcl_present_window_hover_step_v1(
            run->hover_index, run->hover->item_count, step, &next_hover));
    if (moved && next_hover != run->hover_index &&
        present_pages_redraw(run, run->focused_control, next_hover))
        run->hover_index = next_hover;
}

static void present_pages_hover_pointer(struct present_pages_run *run,
    const RGFW_event *event)
{
    i32 window_width = 0, window_height = 0;
    i32 mouse_x = 0, mouse_y = 0;
    uint32_t next_hover = UINT32_MAX;
    if (!present_pages_hover_live(run) ||
        event->type != RGFW_mousePosChanged)
        return;
    (void)RGFW_window_getSize(run->window, &window_width, &window_height);
    if (RGFW_window_getMouse(run->window, &mouse_x, &mouse_y))
        (void)zcl_present_window_hover_at_v1(
            run->hover, run->request->width, run->request->height,
            window_width, window_height, mouse_x, mouse_y, &next_hover);
    if (next_hover != UINT32_MAX && next_hover != run->hover_index &&
        present_pages_redraw(run, run->focused_control, next_hover))
        run->hover_index = next_hover;
}

static void present_pages_resize(struct present_pages_run *run,
    const RGFW_event *event)
{
    if (event->type == RGFW_windowResized) {
        i32 resized_width = 0;
        i32 resized_height = 0;
        (void)RGFW_window_getSize(run->window, &resized_width,
                                  &resized_height);
        bool live_hover = present_pages_hover_live(run);
        bool replaced = present_replace_surface(
            run->window, run->request, resized_width, resized_height,
            &run->surface, &run->scaled_pixels, run->action_count,
            run->focused_control, run->form, run->canvas,
            live_hover ? run->hover : NULL,
            live_hover ? run->hover_index : UINT32_MAX,
            run->required_invalid);
        if (!replaced && run->live) {
            run->redraw_failed = true;
            run->result->outcome = ZCL_PRESENT_WINDOW_DISMISSED;
            run->result->action_index = UINT32_MAX;
            RGFW_window_setShouldClose(run->window, RGFW_TRUE);
            return;
        }
        RGFW_window_blitSurface(run->window, run->surface);
    } else if (event->type == RGFW_windowRefresh) {
        RGFW_window_blitSurface(run->window, run->surface);
    }
}

static bool present_pages_live_event(struct present_pages_run *run, RGFW_event *event)
{
    uint32_t previous_focus = run->focused_control;
    if (!present_live_input(run->live, run->window, run->request, event,
                            run->action_count, &run->focused_control,
                            run->result))
        return false;
    present_pages_pump(run, true);
    /* Focus belongs to the native view, not the owner's page-update flag. */
    if (previous_focus != run->focused_control && !run->redraw_failed &&
        !present_pages_closing(run) &&
        !present_pages_redraw(run, run->focused_control, run->hover_index)) {
        run->redraw_failed = true;
        run->result->outcome = ZCL_PRESENT_WINDOW_DISMISSED;
        run->result->action_index = UINT32_MAX;
        RGFW_window_setShouldClose(run->window, RGFW_TRUE);
    }
    return true;
}

static void present_pages_key_page(const struct present_pages_run *run,
    const RGFW_event *event, uint32_t *next_page)
{
    if (event->key.value == RGFW_pageDown || event->key.value == RGFW_down ||
        event->key.value == RGFW_right)
        (void)zcl_present_window_page_step_v1(
            run->current_page, run->pages->page_count, 1, next_page);
    else if (event->key.value == RGFW_pageUp ||
             event->key.value == RGFW_up || event->key.value == RGFW_left)
        (void)zcl_present_window_page_step_v1(
            run->current_page, run->pages->page_count, -1, next_page);
    else if (event->key.value == RGFW_home)
        *next_page = 0;
    else if (event->key.value == RGFW_end)
        *next_page = run->pages->page_count - 1u;
}

static void present_pages_plain_page(const struct present_pages_run *run,
    const RGFW_event *event, uint32_t *next_page)
{
    if (event->type == RGFW_mouseScroll && event->scroll.y < 0)
        (void)zcl_present_window_page_step_v1(
            run->current_page, run->pages->page_count, 1, next_page);
    else if (event->type == RGFW_mouseScroll && event->scroll.y > 0)
        (void)zcl_present_window_page_step_v1(
            run->current_page, run->pages->page_count, -1, next_page);
    else if (event->type == RGFW_keyPressed)
        present_pages_key_page(run, event, next_page);
}

static uint32_t present_pages_next_page(const struct present_pages_run *run,
    const RGFW_event *event)
{
    uint32_t next_page = run->current_page;
    int32_t render_delta = 0;
    if (run->hovers && !run->hovers_first_page_only &&
        event->type == RGFW_keyPressed &&
        zcl_present_window_hover_render_delta_v1(event->key.sym,
                                                 &render_delta))
        (void)zcl_present_window_page_step_v1(
            run->current_page, run->pages->page_count, render_delta,
            &next_page);
    else if (!run->hovers || run->hovers_first_page_only)
        present_pages_plain_page(run, event, &next_page);
    return next_page;
}

static void present_pages_change_page(struct present_pages_run *run,
    uint32_t next_page)
{
    i32 window_width = 0, window_height = 0;
    if (next_page == run->current_page) return;
    (void)RGFW_window_getSize(run->window, &window_width, &window_height);
    const struct zcl_present_window_v1 *next =
        &run->pages->pages[next_page];
    const struct zcl_present_window_hover_v1 *next_hover =
        run->hovers ? ((run->hovers_first_page_only && next_page != 0u)
                           ? NULL : &run->hovers[next_page]) : NULL;
    uint32_t next_hover_index = run->hover_index;
    if (next_hover && next_hover_index >= next_hover->item_count)
        next_hover_index = next_hover->item_count - 1u;
    if (!next_hover)
        next_hover_index = UINT32_MAX;
    if (present_replace_surface(
            run->window, next, window_width, window_height,
            &run->surface, &run->scaled_pixels, run->action_count,
            run->focused_control, run->form, run->canvas, next_hover,
            next_hover_index, run->required_invalid)) {
        run->current_page = next_page;
        run->request = next;
        run->hover = next_hover;
        run->hover_index = next_hover_index;
        RGFW_window_blitSurface(run->window, run->surface);
    }
}

static bool present_pages_tab_key(struct present_pages_run *run,
    const RGFW_event *event)
{
    uint32_t next_control = run->focused_control;
    if (event->key.value != RGFW_tab || run->action_count == 0)
        return false;
    int32_t direction = (event->key.mod & RGFW_modShift) ? -1 : 1;
    bool stepped = run->form
        ? zcl_present_window_form_focus_step_v1(
              run->form, run->action_count, run->focused_control, direction,
              &next_control)
        : (run->canvas
            ? zcl_present_window_canvas_focus_step_v1(
                  run->action_count, run->focused_control, direction,
                  &next_control)
            : zcl_present_window_action_focus_step_v1(
                  run->focused_control, run->action_count, direction,
                  &next_control));
    if (stepped && present_pages_redraw(run, next_control,
                                        run->hover_index))
        run->focused_control = next_control;
    return true;
}

/* Clipboard read is explicit user action; no text is changed on refusal. */
#if (defined(__linux__) && defined(RGFW_X11)) || defined(__APPLE__)
static bool present_paste_ascii(const char *bytes, size_t len,
                                struct zcl_present_window_form_field_v1 *field)
{
    size_t prior = strlen(field->value);
    if (!len || len > ZCL_PRESENT_WINDOW_FORM_VALUE_MAX - prior ||
        (field->flags & ZCL_PRESENT_WINDOW_FORM_READ_ONLY)) return false;
    for (size_t i = 0; i < len; i++)
        if ((unsigned char)bytes[i] < 0x20u || (unsigned char)bytes[i] > 0x7eu) return false;
    memcpy(field->value + prior, bytes, len);
    field->value[prior + len] = 0;
    return true;
}
#endif
#if defined(__linux__) && defined(RGFW_X11)
static bool present_x11_paste_wait(Display *d, Window w, Atom selection,
                                   Atom target, Atom property)
{
    int64_t start = platform_time_monotonic_ms();
    if (start <= 0 || start > INT64_MAX - 1000) return false;
    int64_t deadline = start + 1000;
    XConvertSelection(d, selection, target, property, w, CurrentTime);
    XFlush(d);
    for (;;) {
        while (XPending(d)) {
            int64_t now = platform_time_monotonic_ms();
            if (now <= 0 || now >= deadline) return false;
            XEvent e; XNextEvent(d, &e);
            if (e.type == SelectionNotify && e.xselection.requestor == w &&
                e.xselection.selection == selection && e.xselection.target == target)
                return e.xselection.property == property;
        }
        int64_t now = platform_time_monotonic_ms();
        if (now <= 0 || now >= deadline) return false;
        struct pollfd p = {.fd = ConnectionNumber(d), .events = POLLIN};
        int wait = (int)(deadline - now);
        int n = poll(&p, 1, wait);
        if (n < 0 && errno != EINTR) return false;
    }
}
static bool present_x11_paste_own(struct zcl_present_window_form_field_v1 *field)
{
    RGFW_info *info = RGFW_getInfo();
    if (!info || !info->display || !info->clipboard || !info->clipboard_len) return false;
    Atom selection = XInternAtom(info->display, "CLIPBOARD", False);
    if (XGetSelectionOwner(info->display, selection) != info->helperWindow) return false;
    size_t len = info->clipboard_len - 1u;
    char bytes[ZCL_PRESENT_WINDOW_FORM_VALUE_MAX + 1u];
    if (len > ZCL_PRESENT_WINDOW_FORM_VALUE_MAX) return false;
    memcpy(bytes, info->clipboard, len);
    if (XGetSelectionOwner(info->display, selection) != info->helperWindow) return false;
    return present_paste_ascii(bytes, len, field);
}
static bool present_x11_paste_external(struct zcl_present_window_form_field_v1 *field)
{
    Display *d = XOpenDisplay(NULL);
    if (!d) return false;
    Window w = XCreateWindow(d, DefaultRootWindow(d), 0, 0, 1, 1, 0,
                             CopyFromParent, InputOutput, CopyFromParent, 0, NULL);
    Atom selection = XInternAtom(d, "CLIPBOARD", False);
    Atom target = XInternAtom(d, "UTF8_STRING", False);
    Atom property = XInternAtom(d, "Z23_FORM_PASTE", False);
    bool ok = w && XGetSelectionOwner(d, selection) != None &&
              present_x11_paste_wait(d, w, selection, target, property);
    Atom actual = None; int format = 0; unsigned long n = 0, remaining = 0;
    unsigned char *bytes = NULL;
    if (ok) {
        int rc = XGetWindowProperty(d, w, property, 0, 65, True, target,
                                    &actual, &format, &n, &remaining, &bytes);
        ok = rc == Success && actual == target && format == 8 && !remaining &&
             n <= ZCL_PRESENT_WINDOW_FORM_VALUE_MAX && bytes &&
             present_paste_ascii((const char *)bytes, (size_t)n, field);
    }
    if (bytes) XFree(bytes);
    if (w) XDestroyWindow(d, w);
    XCloseDisplay(d);
    return ok;
}
#endif
#if defined(__linux__) && defined(RGFW_X11)
static bool present_x11_paste(struct zcl_present_window_form_field_v1 *field)
{
#if defined(RGFW_WAYLAND)
    if (RGFW_usingWayland()) return false;
#endif
    RGFW_info *info = RGFW_getInfo();
    if (!info || !info->display) return false;
    Atom selection = XInternAtom(info->display, "CLIPBOARD", False);
    if (XGetSelectionOwner(info->display, selection) == info->helperWindow)
        return present_x11_paste_own(field);
    return present_x11_paste_external(field);
}
#endif
#if defined(__APPLE__)
static bool present_macos_paste(struct zcl_present_window_form_field_v1 *field)
{
    const char *bytes = NSPasteboard_stringForType(NSPasteboard_generalPasteboard(),
                                                    NSPasteboardTypeString, NULL);
    if (!bytes) return false;
    size_t len = strnlen(bytes, ZCL_PRESENT_WINDOW_FORM_VALUE_MAX + 1u);
    return len <= ZCL_PRESENT_WINDOW_FORM_VALUE_MAX && present_paste_ascii(bytes, len, field);
}
#endif

static bool present_form_paste(struct zcl_present_window_form_field_v1 *field)
{
#if defined(__linux__) && defined(RGFW_X11)
    return present_x11_paste(field);
#elif defined(__APPLE__)
    return present_macos_paste(field);
#else
    (void)field; return false;
#endif
}

bool present_pages_form_edit(struct present_pages_run *run,
    const RGFW_event *event)
{
    bool changed = false;
    if (event->key.value == RGFW_v &&
        (event->key.mod & (RGFW_modControl | RGFW_modSuper)) &&
        !(event->key.mod & RGFW_modAlt)) {
        changed = present_form_paste(&run->form->fields[run->focused_control]);
        if (changed) run->required_invalid = false;
    } else if (event->key.value == RGFW_return) {
        uint32_t next_control = run->focused_control;
        if (zcl_present_window_form_focus_step_v1(
                run->form, run->action_count, run->focused_control, 1,
                &next_control)) {
            run->focused_control = next_control;
            changed = true;
        }
    } else if (event->key.value == RGFW_backSpace) {
        changed = zcl_present_window_form_edit_v1(
            run->form, run->focused_control, 0, true);
        run->required_invalid = false;
    } else if (!(event->key.mod &
                 (RGFW_modControl | RGFW_modAlt | RGFW_modSuper)) &&
               event->key.sym >= 0x20u && event->key.sym <= 0x7eu) {
        changed = zcl_present_window_form_edit_v1(
            run->form, run->focused_control, event->key.sym, false);
        run->required_invalid = false;
    }
    return changed;
}

static bool present_pages_form_key(struct present_pages_run *run,
    const RGFW_event *event)
{
    if (!run->form || run->focused_control >= run->form->field_count)
        return false;
    if (present_pages_form_edit(run, event)) {
        present_pages_pump(run, false);
        (void)present_pages_redraw(run, run->focused_control,
                                   run->hover_index);
    }
    return true;
}

static bool present_pages_canvas_edit(struct present_pages_run *run,
    const RGFW_event *event)
{
    bool changed = false;
    int32_t step = (event->key.mod & RGFW_modShift) ? 1 : 10;
    if (event->key.value == RGFW_return) {
        uint32_t next_control = run->focused_control;
        if (zcl_present_window_canvas_focus_step_v1(
                run->action_count, run->focused_control, 1, &next_control)) {
            run->focused_control = next_control;
            changed = true;
        }
    } else if (event->key.value == RGFW_left) {
        changed = zcl_present_window_canvas_step_v1(run->canvas, -step, 0);
    } else if (event->key.value == RGFW_right) {
        changed = zcl_present_window_canvas_step_v1(run->canvas, step, 0);
    } else if (event->key.value == RGFW_up) {
        changed = zcl_present_window_canvas_step_v1(run->canvas, 0, -step);
    } else if (event->key.value == RGFW_down) {
        changed = zcl_present_window_canvas_step_v1(run->canvas, 0, step);
    }
    return changed;
}

static bool present_pages_canvas_key(struct present_pages_run *run,
    const RGFW_event *event)
{
    if (!run->canvas || run->focused_control != 0) return false;
    if (present_pages_canvas_edit(run, event))
        (void)present_pages_redraw(run, run->focused_control,
                                   run->hover_index);
    return true;
}

static void present_pages_action_key(struct present_pages_run *run,
    const RGFW_event *event)
{
    if ((event->key.value != RGFW_return && event->key.value != RGFW_space) ||
        run->action_count == 0)
        return;
    uint32_t action = run->form
        ? run->focused_control - run->form->field_count
        : (run->canvas ? run->focused_control - 1u : run->focused_control);
    if (run->form && action == 1u &&
        !zcl_present_form_required_complete_internal(run->form)) {
        run->required_invalid = true;
        (void)present_pages_redraw(run, run->focused_control,
                                   run->hover_index);
    } else {
        present_pages_finish(run, action);
    }
}

void present_pages_number_keys(struct present_pages_run *run,
    const RGFW_event *event)
{
    static const RGFW_key action_keys[] = {
        RGFW_1, RGFW_2, RGFW_3, RGFW_4,
    };
    /* Keep the array bound local even though entry validation already
     * rejects action_count > 4. LTO must be able to prove this read is
     * bounded without depending on a distant control-flow fact. */
    for (uint32_t i = 0;
         i < run->action_count && i < ZCL_PRESENT_WINDOW_ACTIONS_MAX;
         i++) {
        if (event->key.value != action_keys[i]) continue;
        present_pages_finish(run, i);
    }
}

/* Synchronous UI-thread copy. Availability and Stop are serialized by the
 * trusted live owner; this function confirms the platform clipboard result. */
bool zcl_present_window_copy_text_v1(const char *text)
{
#if defined(__APPLE__) || (defined(__linux__) && defined(RGFW_X11))
    if (!text || !RGFW_getInfo() || !RGFW_getInfo()->root) return false;
    size_t n = strnlen(text, ZCL_PRESENT_COPY_TEXT_MAX + 1u);
    if (n > ZCL_PRESENT_COPY_TEXT_MAX) return false;
#if defined(__linux__)
#if defined(RGFW_WAYLAND)
    if (RGFW_usingWayland()) return false;
#endif
    RGFW_info *info = RGFW_getInfo(); if (!info->display) return false;
#endif
    RGFW_writeClipboard(text, (u32)(n + 1u));
#if defined(__APPLE__)
    const char *copied = NSPasteboard_stringForType(NSPasteboard_generalPasteboard(), NSPasteboardTypeString, NULL);
    return copied && strnlen(copied, n + 1u) == n && !memcmp(copied, text, n);
#else
    Atom selection = XInternAtom(info->display, "CLIPBOARD", False);
    return XGetSelectionOwner(info->display, selection) == info->helperWindow &&
        info->clipboard && info->clipboard_len == n + 1u && !memcmp(info->clipboard, text, n + 1u);
#endif
#else
    (void)text; return false;
#endif
}

static void present_pages_event(struct present_pages_run *run, RGFW_event *event)
{
    if (run->live) present_live_exit_key(run, event);
    if (present_pages_live_event(run, event)) return;
    /* A close reaches the owner before any loop exit check; the event is then spent. */
    if (run->live && present_pages_closing(run)) {
        present_pages_pump(run, true);
        return;
    }
    present_pages_resize(run, event);
    if (run->redraw_failed) return;
    present_pages_hover_pointer(run, event);
    present_pages_hover_scroll(run, event);
    present_pages_pointer(run, event);
    present_pages_change_page(run, present_pages_next_page(run, event));
    if (event->type != RGFW_keyPressed) return;
    if (present_pages_tab_key(run, event)) return;
    if (present_pages_form_key(run, event)) return;
    if (present_pages_canvas_key(run, event)) return;
    present_pages_action_key(run, event);
    if (run->form || run->canvas) return;
    present_pages_plain_key(run, event);
}

void present_pages_loop(struct present_pages_run *run)
{
    while (!present_pages_closing(run)) {
        RGFW_event event; bool saw_event = false;
        while (present_pages_poll_event(run->window, &event)) {
            saw_event = true;
            present_pages_event(run, &event);
            if (run->redraw_failed || (run->live && present_pages_closing(run))) break;
        }
        if (run->redraw_failed || (run->live && present_pages_closing(run))) break;
        present_pages_pump(run, true);
        if (!saw_event && !present_pages_closing(run))
            RGFW_waitForEvent(100);
    }
}
#endif
