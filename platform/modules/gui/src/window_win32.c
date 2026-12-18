/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * Purpose: Win32 window backend (user32 + gdi32 only): per-monitor DPI v2,
 * message pump with zero idle CPU, UTF-16 text input, CPU framebuffer
 * presented with SetDIBitsToDevice, clipboard, cursor, fullscreen and raw
 * relative mouse. GL windows are created by window_win32_gl.c. */
#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <windowsx.h>

#include <limits.h>
#include <stdio.h>
#include <string.h>

#include "base/safe_alloc.h"
#include "gui/ui.h"
#include "gui/backend_contract.h"
#include "gui_internal.h"

#define WM_GUI_WAKE (WM_APP + 1)
#define LIVE_TIMER_ID 0x5a23u /* modal size/move loop tick */
#define LIVE_TIMER_MS 16u

/* The stock cursor ids spelled out so the file builds with and without UNICODE:
 * the IDC_* macros are char * unless UNICODE is defined. */
#define CURSOR_ARROW MAKEINTRESOURCEW(32512)
#define CURSOR_IBEAM MAKEINTRESOURCEW(32513)
#define CURSOR_WAIT MAKEINTRESOURCEW(32514)
#define CURSOR_HAND MAKEINTRESOURCEW(32649)

static_assert(WHEEL_PAGESCROLL == 0xffffffffu, "wheel page sentinel");

struct w32 {
    HWND hwnd;
    HDC mem_dc;
    HBITMAP bitmap;
    HBRUSH bg_brush;
    uint32_t bg_color;
    UINT dpi;
    bool gl;
    bool fullscreen, resizable;
    WINDOWPLACEMENT saved;
    DWORD saved_style;
    wchar_t hi_surrogate;
    struct gpar_click click;
    uint8_t clicks, buttons_down;
    bool tracking_leave;
    enum gui_mouse_mode mouse_mode;
    bool raw_registered, cursor_hidden, releasing_capture;
    bool modal; /* inside the OS size/move loop */
    bool dpi_changing; /* SetWindowPos sends WM_SIZE synchronously. */
    bool size_received;
    enum gui_cursor cursor;
    uint32_t wheel_lines; /* SPI_GETWHEELSCROLLLINES; 3 when the API fails */
};

static struct w32 *st(const struct gui_window *w) { return (struct w32 *)w->be; }

typedef UINT (WINAPI *get_dpi_for_window_fn)(HWND);
typedef UINT (WINAPI *get_dpi_for_system_fn)(void);
typedef BOOL (WINAPI *adjust_rect_dpi_fn)(LPRECT, DWORD, BOOL, DWORD, UINT);
typedef BOOL (WINAPI *set_dpi_ctx_fn)(HANDLE);
typedef HRESULT (WINAPI *dwm_set_attr_fn)(HWND, DWORD, LPCVOID, DWORD);

static FARPROC user32_proc(const char *name)
{
    HMODULE u = GetModuleHandleW(L"user32.dll");
    return u ? GetProcAddress(u, name) : NULL;
}

static UINT dpi_of(HWND h)
{
    static bool loaded;
    static get_dpi_for_window_fn fn_win;
    static get_dpi_for_system_fn fn_sys;
    if (!loaded) {
        fn_win = GUI_FN_CAST(get_dpi_for_window_fn, user32_proc("GetDpiForWindow"));
        fn_sys = GUI_FN_CAST(get_dpi_for_system_fn, user32_proc("GetDpiForSystem"));
        loaded = true;
    }
    UINT d = fn_win && h ? fn_win(h) : 0;
    if (!d) d = fn_sys ? fn_sys() : 96;
    return d ? d : 96;
}

static BOOL adjust_frame(RECT *r, DWORD style, DWORD ex_style, UINT dpi)
{
    static bool loaded;
    static adjust_rect_dpi_fn fn_adj;
    if (!loaded) {
        fn_adj = GUI_FN_CAST(adjust_rect_dpi_fn, user32_proc("AdjustWindowRectExForDpi"));
        loaded = true;
    }
    return fn_adj ? fn_adj(r, style, FALSE, ex_style, dpi)
                  : AdjustWindowRectEx(r, style, FALSE, ex_style);
}

static COLORREF colorref_of(uint32_t rgb)
{
    return (COLORREF)gpar_colorref(rgb);
}

/* 35/36/34 = DWMWA_CAPTION_COLOR, DWMWA_TEXT_COLOR, DWMWA_BORDER_COLOR.
 * Windows 10 ignores the attributes. */
static void paint_caption(dwm_set_attr_fn set_attr, HWND h)
{
    /* Beta 15 Greenback chrome: #080a09 caption, #e8ece9 text, #232b26 border. */
    COLORREF caption = colorref_of(gui_theme(GS_RAIL)->bg);
    COLORREF text = colorref_of(gui_theme(GS_BODY)->fg);
    COLORREF border = colorref_of(gui_theme(GS_CARD)->border);
    (void)set_attr(h, 35u, &caption, (DWORD)sizeof(caption));
    (void)set_attr(h, 36u, &text, (DWORD)sizeof(text));
    (void)set_attr(h, 34u, &border, (DWORD)sizeof(border));
}

static void apply_dark_titlebar(HWND h)
{
    HMODULE dwm = LoadLibraryExW(L"dwmapi.dll", NULL, LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (!dwm) return;
    dwm_set_attr_fn set_attr = GUI_FN_CAST(dwm_set_attr_fn, GetProcAddress(dwm, "DwmSetWindowAttribute"));
    if (set_attr) {
        BOOL dark = TRUE;
        /* 20 = DWMWA_USE_IMMERSIVE_DARK_MODE (Win10 20H1+/Win11); 19 = Win10 1809-1909. */
        if (FAILED(set_attr(h, 20u, &dark, (DWORD)sizeof(dark))))
            (void)set_attr(h, 19u, &dark, (DWORD)sizeof(dark));
        paint_caption(set_attr, h);
    }
    FreeLibrary(dwm);
}

static void refresh_wheel_lines(struct w32 *s)
{
    UINT lines = 3;
    if (!SystemParametersInfoW(SPI_GETWHEELSCROLLLINES, 0, &lines, 0))
        lines = 3;
    s->wheel_lines = (uint32_t)lines;
}

static void make_dpi_aware(void)
{
    static bool done;
    if (done) return;
    done = true;
    set_dpi_ctx_fn f = GUI_FN_CAST(set_dpi_ctx_fn, user32_proc("SetProcessDpiAwarenessContext"));
    if (f && f((HANDLE)-4)) return; /* PER_MONITOR_AWARE_V2 */
    SetProcessDPIAware();
}

/* AltGr reports as Ctrl+Alt; on layouts that have it the right Alt arrives with
 * a synthetic left Ctrl, and neither is a shortcut modifier then. */
static uint32_t cur_mods(void)
{
    uint32_t m = 0;
    bool altgr = (GetKeyState(VK_RMENU) & 0x8000) && (GetKeyState(VK_LCONTROL) & 0x8000) &&
                 !(GetKeyState(VK_RCONTROL) & 0x8000);
    if (GetKeyState(VK_SHIFT) & 0x8000) m |= GUI_MOD_SHIFT;
    if (!altgr && (GetKeyState(VK_CONTROL) & 0x8000)) m |= GUI_MOD_CTRL;
    if (!altgr && (GetKeyState(VK_MENU) & 0x8000)) m |= GUI_MOD_ALT;
    if ((GetKeyState(VK_LWIN) | GetKeyState(VK_RWIN)) & 0x8000) m |= GUI_MOD_SUPER;
    return m;
}

static enum gui_key map_vk(WPARAM vk)
{
    return gpar_lookup_key(GPAR_WIN32, (uint32_t)vk);
}

static void push_key(struct gui_window *w, WPARAM vk, LPARAM lp, bool down)
{
    enum gui_key k = map_vk(vk);
    if (k == GUI_KEY_NONE) return;
    struct gui_event e = gpar_key_event(GPAR_WIN32, (uint32_t)vk,
        (uint32_t)((lp >> 16) & 0xFF), cur_mods(), down, (lp & (1 << 30)) != 0);
    gui_ring_push(w, &e);
}

static void push_text(struct gui_window *w, uint32_t cp)
{
    if (cp < 0x20u || cp == 0x7Fu) return; /* Tab/Enter arrive as keys */
    struct gui_event e = { .type = GUI_EV_TEXT, .mods = cur_mods(), .text = { cp } };
    gui_ring_push(w, &e);
}

static void on_char(struct gui_window *w, wchar_t c)
{
    struct w32 *s = st(w);
    if (c >= 0xD800 && c <= 0xDBFF) { s->hi_surrogate = c; return; }
    if (c >= 0xDC00 && c <= 0xDFFF) {
        if (s->hi_surrogate)
            push_text(w, 0x10000u + (((uint32_t)s->hi_surrogate - 0xD800u) << 10) +
                             ((uint32_t)c - 0xDC00u));
        s->hi_surrogate = 0;
        return;
    }
    s->hi_surrogate = 0;
    push_text(w, c);
}

static void on_button(struct gui_window *w, LPARAM lp, uint8_t button, bool down)
{
    struct w32 *s = st(w);
    int32_t x = GET_X_LPARAM(lp), y = GET_Y_LPARAM(lp);
    uint8_t clicks = 1;
    button = gpar_button(GPAR_WIN32, button);
    if (!button) return;
    uint8_t bit = (uint8_t)(1u << button);
    if (down) {
        struct gpar_click_policy policy = {
            (uint64_t)GetDoubleClickTime() * 1000000u,
            GetSystemMetrics(SM_CXDOUBLECLK) / 2, GetSystemMetrics(SM_CYDOUBLECLK) / 2
        };
        clicks = gpar_click_count(&s->click, &policy, gui_now_ns(), x, y, button);
        s->clicks = clicks;
        s->buttons_down |= bit;
        SetCapture(s->hwnd);
    } else {
        if (!(s->buttons_down & bit)) return;
        s->buttons_down &= (uint8_t)~bit;
        clicks = s->clicks ? s->clicks : 1;
        if (!s->buttons_down && GetCapture() == s->hwnd) {
            /* ReleaseCapture sends WM_CAPTURECHANGED synchronously. */
            s->releasing_capture = true;
            ReleaseCapture();
            s->releasing_capture = false;
        }
    }
    struct gui_event e = { .type = GUI_EV_MOUSE_BUTTON, .mods = cur_mods(),
                           .button = { x, y, button, down, clicks } };
    gui_ring_push(w, &e);
}

static void cancel_buttons(struct gui_window *w)
{
    struct w32 *s = st(w);
    for (uint8_t button = 1; button <= 3; button++) {
        if (!(s->buttons_down & (1u << button))) continue;
        struct gui_event e = { .type = GUI_EV_MOUSE_BUTTON,
                               .button = { -1, -1, button, false, 1 } };
        gui_ring_push(w, &e);
    }
    s->buttons_down = 0;
    s->click = (struct gpar_click){0};
    s->clicks = 0;
}

static float vertical_wheel(const struct w32 *s, float delta)
{
    float scale = gpar_wheel_line_scale(s->wheel_lines);
    return scale == 1.0f ? delta : delta * scale;
}

static void on_wheel(struct gui_window *w, WPARAM wp, LPARAM lp, bool horizontal)
{
    struct w32 *s = st(w);
    POINT p = { GET_X_LPARAM(lp), GET_Y_LPARAM(lp) };
    ScreenToClient(s->hwnd, &p);
    float d = (float)GET_WHEEL_DELTA_WPARAM(wp);
    if (!horizontal) d = vertical_wheel(s, d);
    struct gui_event e;
    if (gpar_wheel_event(GPAR_WIN32, horizontal ? d : 0.0f,
                         horizontal ? 0.0f : d, false, p.x, p.y, cur_mods(), &e))
        gui_ring_push(w, &e);
}

static void on_raw_input(struct gui_window *w, LPARAM lp)
{
    RAWINPUT ri;
    UINT sz = sizeof(ri);
    if (GetRawInputData((HRAWINPUT)lp, RID_INPUT, &ri, &sz, sizeof(RAWINPUTHEADER)) == (UINT)-1)
        return;
    if (ri.header.dwType != RIM_TYPEMOUSE || st(w)->mouse_mode != GUI_MOUSE_RELATIVE) return;
    struct gui_event e = { .type = GUI_EV_MOUSE_RELATIVE,
        .rel = { (float)ri.data.mouse.lLastX, (float)ri.data.mouse.lLastY } };
    gui_ring_push(w, &e);
}

static void on_size(struct gui_window *w, WPARAM wp)
{
    struct w32 *s = st(w);
    if (wp == SIZE_MINIMIZED || s->dpi_changing) return;
    RECT rc;
    if (!GetClientRect(s->hwnd, &rc)) return;
    float scale = (float)s->dpi / 96.0f;
    if (s->gl) (void)gui_geometry_apply(w, rc.right - rc.left, rc.bottom - rc.top, scale);
    else {
        gui_geometry_defer(w, rc.right - rc.left, rc.bottom - rc.top, scale);
        s->size_received = true;
    }
}

static void on_dpi(struct gui_window *w, WPARAM wp, LPARAM lp)
{
    struct w32 *s = st(w);
    s->dpi = HIWORD(wp) ? HIWORD(wp) : 96;
    if (s->dpi_changing) return;
    const RECT *r = (const RECT *)lp;
    s->dpi_changing = true;
    SetWindowPos(s->hwnd, NULL, r->left, r->top, r->right - r->left,
                 r->bottom - r->top, SWP_NOZORDER | SWP_NOACTIVATE);
    s->dpi_changing = false;
    RECT rc;
    if (GetClientRect(s->hwnd, &rc))
        (void)gui_geometry_apply(w, rc.right - rc.left, rc.bottom - rc.top,
                                 (float)s->dpi / 96.0f);
}

static void init_bmi(BITMAPINFO *bmi, int32_t w, int32_t h)
{
    memset(bmi, 0, sizeof(*bmi));
    bmi->bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bmi->bmiHeader.biWidth = w;
    bmi->bmiHeader.biHeight = -h; /* top-down */
    bmi->bmiHeader.biPlanes = 1;
    bmi->bmiHeader.biBitCount = 32;
    bmi->bmiHeader.biCompression = BI_RGB;
}

static uint32_t *w32_resize_frame(struct gui_window *w, int32_t width, int32_t height)
{
    struct w32 *s = st(w);
    if (!s->mem_dc) s->mem_dc = CreateCompatibleDC(NULL);
    if (!s->mem_dc) return NULL;
    BITMAPINFO bmi;
    init_bmi(&bmi, width, height);
    void *bits = NULL;
    HBITMAP bitmap = CreateDIBSection(s->mem_dc, &bmi, DIB_RGB_COLORS, &bits, NULL, 0);
    if (!bitmap) return NULL;
    if (!SelectObject(s->mem_dc, bitmap)) {
        DeleteObject(bitmap);
        return NULL;
    }
    if (s->bitmap) DeleteObject(s->bitmap);
    s->bitmap = bitmap;
    memset(bits, 0, (size_t)width * (size_t)height * sizeof(uint32_t));
    return bits;
}

static bool blit_frame(const struct gui_window *w, HDC dc, struct gui_rect r)
{
    if (!gui_rect_clip_frame(&r, w->fb_w, w->fb_h)) return true;
    return BitBlt(dc, r.x, r.y, r.w, r.h, st(w)->mem_dc, r.x, r.y, SRCCOPY) != 0;
}

static HCURSOR cursor_handle(enum gui_cursor c)
{
    static HCURSOR cache[4];
    static LPCWSTR const ids[4] = { CURSOR_ARROW, CURSOR_IBEAM, CURSOR_HAND, CURSOR_WAIT };
    unsigned idx = (unsigned)c < 4u ? (unsigned)c : 0u;
    if (!cache[idx]) cache[idx] = LoadCursorW(NULL, ids[idx]);
    return cache[idx];
}

static void set_client_cursor(const struct w32 *s)
{
    HCURSOR cursor = s->mouse_mode == GUI_MOUSE_NORMAL ? cursor_handle(s->cursor) : NULL;
    if (GetCursor() != cursor) SetCursor(cursor);
}

static HBRUSH bg_brush_of(struct w32 *s, uint32_t bg)
{
    if (!s->bg_brush || s->bg_color != bg) {
        if (s->bg_brush) DeleteObject(s->bg_brush);
        s->bg_brush = CreateSolidBrush(RGB((bg >> 16) & 0xFF, (bg >> 8) & 0xFF, bg & 0xFF));
        s->bg_color = bg;
    }
    return s->bg_brush;
}

/* Paint what the framebuffer covers, then fill the rest of the dirty rectangle
 * (newly exposed area while a drag-resize is ahead of the app) with the screen
 * background instead of leaving whatever the window held. */
static void on_paint(struct gui_window *w, HWND h)
{
    /* The modal timer coalesces resize events. If Windows needs pixels first,
     * give the app the latest geometry before blitting the old frame. */
    if (st(w)->modal && w->geometry_pending) gui_live_tick(w);
    PAINTSTRUCT ps;
    HDC dc = BeginPaint(h, &ps);
    if (w->surface == GUI_SURFACE_CPU) {
        if (w->fb) {
            if (blit_frame(w, dc, (struct gui_rect){ ps.rcPaint.left, ps.rcPaint.top,
                    ps.rcPaint.right - ps.rcPaint.left, ps.rcPaint.bottom - ps.rcPaint.top }))
                ExcludeClipRect(dc, 0, 0, w->fb_w, w->fb_h);
            GdiFlush();
        }
        HBRUSH br = bg_brush_of(st(w), gui_theme(GS_SCREEN)->bg);
        if (br) FillRect(dc, &ps.rcPaint, br);
    }
    EndPaint(h, &ps);
    struct gui_event e = { .type = GUI_EV_EXPOSE };
    gui_ring_push(w, &e);
}

static void on_minmax(struct gui_window *w, HWND h, LPARAM lp)
{
    MINMAXINFO *mm = (MINMAXINFO *)lp;
    DWORD style = (DWORD)GetWindowLongPtrW(h, GWL_STYLE);
    if (style & WS_POPUP) return;
    UINT dpi = st(w)->dpi;
    RECT r = {0};
    if (!adjust_frame(&r, style, (DWORD)GetWindowLongPtrW(h, GWL_EXSTYLE), dpi)) return;
    LONG width = MulDiv(w->min_w, (int)dpi, 96);
    LONG height = MulDiv(w->min_h, (int)dpi, 96);
    if (width > 0 && width <= LONG_MAX - (r.right - r.left))
        mm->ptMinTrackSize.x = width + (r.right - r.left);
    if (height > 0 && height <= LONG_MAX - (r.bottom - r.top))
        mm->ptMinTrackSize.y = height + (r.bottom - r.top);
}

static void push_simple(struct gui_window *w, struct gui_event e) { gui_ring_push(w, &e); }
static bool w32_mouse_mode(struct gui_window *w, enum gui_mouse_mode mode);

static void on_focus(struct gui_window *w, bool gained)
{
    struct w32 *s = st(w);
    push_simple(w, (struct gui_event){ .type = GUI_EV_FOCUS, .focus = { gained } });
    if (!gained) {
        s->hi_surrogate = 0;
        cancel_buttons(w);
        if (GetCapture() == s->hwnd) ReleaseCapture();
        if (s->mouse_mode == GUI_MOUSE_RELATIVE) ClipCursor(NULL);
    } else if (s->mouse_mode == GUI_MOUSE_RELATIVE) {
        (void)w32_mouse_mode(w, s->mouse_mode);
    }
}

/* The OS runs its own loop while the user drags a border or the title bar:
 * the app loop is starved, so a timer ticks the live hook (render, drain
 * events, run the app timers) until WM_EXITSIZEMOVE. */
static void modal_enter(struct gui_window *w, HWND h)
{
    st(w)->modal = true;
    SetCoalescableTimer(h, LIVE_TIMER_ID, LIVE_TIMER_MS, NULL, TIMERV_NO_COALESCING);
}

static void modal_exit(struct gui_window *w, HWND h)
{
    KillTimer(h, LIVE_TIMER_ID);
    st(w)->modal = false;
    gui_live_tick(w); /* settle on the final size */
}

/* Size and move messages, including the OS modal loop. */
static LRESULT size_msg(struct gui_window *w, HWND h, UINT m, WPARAM wp, bool *handled)
{
    *handled = true;
    switch (m) {
    case WM_SIZE:
        if (st(w)->dpi_changing) return 0;
        on_size(w, wp);
        if (st(w)->modal && st(w)->gl) gui_live_tick(w);
        return 0;
    case WM_ENTERSIZEMOVE: modal_enter(w, h); return 0;
    case WM_EXITSIZEMOVE: modal_exit(w, h); return 0;
    case WM_TIMER:
        if (wp != LIVE_TIMER_ID) break;
        if (st(w)->modal) gui_live_tick(w);
        return 0;
    default: break;
    }
    *handled = false;
    return 0;
}

/* Window-state messages. *handled is false when the default procedure runs. */
static LRESULT win_msg(struct gui_window *w, HWND h, UINT m, WPARAM wp, LPARAM lp, bool *handled)
{
    *handled = true;
    switch (m) {
    case WM_CLOSE: push_simple(w, (struct gui_event){ .type = GUI_EV_CLOSE }); return 0;
    case WM_ERASEBKGND: return 1;
    case WM_PAINT: on_paint(w, h); return 0;
    case WM_DPICHANGED: on_dpi(w, wp, lp); return 0;
    case WM_GETMINMAXINFO: on_minmax(w, h, lp); return 0;
    case WM_SETCURSOR:
        if (LOWORD(lp) != HTCLIENT) break;
        set_client_cursor(st(w));
        return TRUE;
    case WM_CAPTURECHANGED:
        if (!st(w)->releasing_capture && (HWND)lp != h) cancel_buttons(w);
        return 0;
    case WM_GUI_WAKE: return 0;
    case WM_SETTINGCHANGE: refresh_wheel_lines(st(w)); break;
    default: break;
    }
    *handled = false;
    return 0;
}

static bool is_ascii_alnum(WPARAM wp)
{
    return (wp >= 'A' && wp <= 'Z') || (wp >= 'a' && wp <= 'z') || (wp >= '0' && wp <= '9');
}

static LRESULT key_msg(struct gui_window *w, HWND h, UINT m, WPARAM wp, LPARAM lp, bool *handled)
{
    *handled = true;
    switch (m) {
    case WM_KEYDOWN:
    case WM_SYSKEYDOWN:
        push_key(w, wp, lp, true);
        return m == WM_SYSKEYDOWN && wp != VK_F10 ? DefWindowProcW(h, m, wp, lp) : 0;
    case WM_KEYUP:
    case WM_SYSKEYUP:
        push_key(w, wp, lp, false);
        return m == WM_SYSKEYUP ? DefWindowProcW(h, m, wp, lp) : 0;
    case WM_CHAR: on_char(w, (wchar_t)wp); return 0;
    case WM_SYSCHAR:
        if (is_ascii_alnum(wp))
            return 0; /* app handles Alt+letter menus; suppress Windows error beep */
        break;
    case WM_UNICHAR:
        if (wp == UNICODE_NOCHAR) return TRUE;
        st(w)->hi_surrogate = 0;
        push_text(w, (uint32_t)wp);
        return FALSE;
    default: break;
    }
    *handled = false;
    return 0;
}

static void mouse_move(struct gui_window *w, HWND h, int x, int y)
{
    struct w32 *s = st(w);
    if (!s->tracking_leave) {
        TRACKMOUSEEVENT track = { sizeof(track), TME_LEAVE, h, 0 };
        s->tracking_leave = TrackMouseEvent(&track) != FALSE;
    }
    push_simple(w, (struct gui_event){ .type = GUI_EV_MOUSE_MOVE, .mods = cur_mods(),
                .move = { x, y } });
}

static LRESULT mouse_msg(struct gui_window *w, HWND h, UINT m, WPARAM wp, LPARAM lp, bool *handled)
{
    static const struct { UINT msg; uint8_t button; bool down; } k_buttons[] = {
        { WM_LBUTTONDOWN, 1, true }, { WM_LBUTTONUP, 1, false }, { WM_RBUTTONDOWN, 2, true },
        { WM_RBUTTONUP, 2, false }, { WM_MBUTTONDOWN, 3, true }, { WM_MBUTTONUP, 3, false },
    };
    *handled = true;
    for (size_t i = 0; i < sizeof(k_buttons) / sizeof(k_buttons[0]); i++)
        if (m == k_buttons[i].msg) {
            on_button(w, lp, k_buttons[i].button, k_buttons[i].down);
            return 0;
        }
    switch (m) {
    case WM_MOUSEMOVE:
        mouse_move(w, h, GET_X_LPARAM(lp), GET_Y_LPARAM(lp));
        return 0;
    case WM_MOUSELEAVE:
        st(w)->tracking_leave = false;
        push_simple(w, (struct gui_event){ .type = GUI_EV_MOUSE_MOVE, .mods = cur_mods(),
                    .move = { -1, -1 } });
        return 0;
    case WM_CANCELMODE:
        cancel_buttons(w);
        return DefWindowProcW(h, m, wp, lp);
    case WM_MOUSEWHEEL: on_wheel(w, wp, lp, false); return 0;
    case WM_MOUSEHWHEEL: on_wheel(w, wp, lp, true); return 0;
    case WM_INPUT: on_raw_input(w, lp); return DefWindowProcW(h, m, wp, lp);
    default: break;
    }
    *handled = false;
    return 0;
}

static LRESULT CALLBACK wndproc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_NCCREATE) {
        const CREATESTRUCTW *cs = (const CREATESTRUCTW *)lp;
        SetWindowLongPtrW(h, GWLP_USERDATA, (LONG_PTR)cs->lpCreateParams);
        return DefWindowProcW(h, m, wp, lp);
    }
    struct gui_window *w = (struct gui_window *)GetWindowLongPtrW(h, GWLP_USERDATA);
    if (!w || !w->be) return DefWindowProcW(h, m, wp, lp);
    if (m == WM_SETFOCUS || m == WM_KILLFOCUS) {
        on_focus(w, m == WM_SETFOCUS);
        return 0;
    }
    bool handled = false;
    LRESULT r = size_msg(w, h, m, wp, &handled);
    if (!handled) r = win_msg(w, h, m, wp, lp, &handled);
    if (!handled) r = key_msg(w, h, m, wp, lp, &handled);
    if (!handled) r = mouse_msg(w, h, m, wp, lp, &handled);
    return handled ? r : DefWindowProcW(h, m, wp, lp);
}

static bool register_class(const wchar_t *name, bool own_dc)
{
    WNDCLASSEXW wc;
    if (GetClassInfoExW(GetModuleHandleW(NULL), name, &wc)) return true;
    memset(&wc, 0, sizeof(wc));
    wc.cbSize = sizeof(wc);
    wc.style = own_dc ? CS_OWNDC : 0;
    wc.lpfnWndProc = wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.hCursor = cursor_handle(GUI_CURSOR_ARROW);
    wc.lpszClassName = name;
    return RegisterClassExW(&wc) != 0;
}

void gui_win32_err_last(char *err, size_t cap, const char *what)
{
    if (err && cap) snprintf(err, cap, "%s (Windows error %lu). Try reopening the window; if this continues, check your display driver.", what, GetLastError());
}

static LONG initial_pixels(int32_t logical, UINT dpi, LONG limit)
{
    int64_t pixels = ((int64_t)logical * dpi + 48) / 96;
    return pixels < limit ? (LONG)pixels : limit;
}

static bool place_window(HWND h, const RECT *work, DWORD style,
                         const struct gui_window_desc *d, UINT dpi)
{
    LONG ww = work->right - work->left, wh = work->bottom - work->top;
    RECT frame = {0};
    if (!adjust_frame(&frame, style, 0, dpi)) return false;
    int64_t width = (int64_t)initial_pixels(d->width, dpi, ww) + frame.right - frame.left;
    int64_t height = (int64_t)initial_pixels(d->height, dpi, wh) + frame.bottom - frame.top;
    LONG ow = width < ww ? (LONG)width : ww;
    LONG oh = height < wh ? (LONG)height : wh;
    return SetWindowPos(h, NULL, work->left + (ww - ow) / 2, work->top + (wh - oh) / 2,
                        ow, oh, SWP_NOZORDER | SWP_NOACTIVATE) != FALSE;
}

static bool open_hwnd(struct gui_window *w, const struct gui_window_desc *d,
                      const wchar_t *cls)
{
    struct w32 *s = st(w);
    POINT cursor = {0};
    GetCursorPos(&cursor);
    MONITORINFO mi = { .cbSize = sizeof(mi) };
    if (!GetMonitorInfoW(MonitorFromPoint(cursor, MONITOR_DEFAULTTONEAREST), &mi)) return false;
    DWORD style = WS_OVERLAPPEDWINDOW;
    if (!s->resizable) style &= ~(DWORD)(WS_THICKFRAME | WS_MAXIMIZEBOX);
    wchar_t title[256];
    const char *text = d->title_utf8 ? d->title_utf8 : "Z23";
    gui_win32_utf8_to_wide(text, strlen(text), title, 256);
    s->dpi = dpi_of(NULL);
    s->dpi_changing = true;
    s->hwnd = CreateWindowExW(0, cls, title, style, mi.rcWork.left, mi.rcWork.top,
                              1, 1, NULL, NULL, GetModuleHandleW(NULL), w);
    if (!s->hwnd) return false;
    s->dpi = dpi_of(s->hwnd);
    RECT client;
    if (!place_window(s->hwnd, &mi.rcWork, style, d, s->dpi) ||
        !GetClientRect(s->hwnd, &client)) return false;
    s->dpi_changing = false;
    w->scale = (float)s->dpi / 96.0f;
    w->w = client.right - client.left;
    w->h = client.bottom - client.top;
    return true;
}

static void w32_close(struct gui_window *w);

static bool w32_open(struct gui_window *w, const struct gui_window_desc *d,
                     char *err, size_t cap)
{
    make_dpi_aware();
    struct w32 *s = zcl_calloc(1, sizeof(*s), "gui_win32");
    if (!s) {
        if (err && cap) snprintf(err, cap, "out of memory opening window");
        return false;
    }
    w->be = s;
    s->gl = d->surface == GUI_SURFACE_GL;
    s->resizable = (d->flags & GUI_WINDOW_RESIZABLE) != 0;
    const wchar_t *cls = s->gl ? L"Z23GuiGl" : L"Z23GuiCpu";
    if (!register_class(cls, s->gl)) {
        gui_win32_err_last(err, cap, "cannot register window class");
        free(s);
        w->be = NULL;
        return false;
    }
    if (!open_hwnd(w, d, cls)) {
        gui_win32_err_last(err, cap, "cannot create or place window");
        w32_close(w);
        return false;
    }
    refresh_wheel_lines(s);
    apply_dark_titlebar(s->hwnd);
    if (s->gl && !gui_win32_gl_create(w, s->hwnd, d->gl, err, cap)) {
        DestroyWindow(s->hwnd);
        free(s);
        w->be = NULL;
        return false;
    }
    if (d->flags & GUI_WINDOW_FULLSCREEN) gui_window_set_fullscreen(w, true);
    if (!(d->flags & GUI_WINDOW_HIDDEN)) {
        ShowWindow(s->hwnd, SW_SHOW);
        UpdateWindow(s->hwnd);
    }
    return true;
}

static void w32_close(struct gui_window *w)
{
    struct w32 *s = st(w);
    if (!s) return;
    if (s->cursor_hidden) ShowCursor(TRUE);
    if (s->mouse_mode == GUI_MOUSE_RELATIVE) ClipCursor(NULL);
    if (s->raw_registered) {
        RAWINPUTDEVICE rid = { 1, 2, RIDEV_REMOVE, NULL };
        RegisterRawInputDevices(&rid, 1, sizeof(rid));
    }
    if (s->gl) gui_win32_gl_destroy(w);
    if (s->hwnd) DestroyWindow(s->hwnd);
    if (s->bg_brush) DeleteObject(s->bg_brush);
    if (s->mem_dc) DeleteDC(s->mem_dc);
    if (s->bitmap) DeleteObject(s->bitmap);
    free(s);
    w->be = NULL;
}

static void pump(void)
{
    MSG msg;
    while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
}

static void w32_wait(struct gui_window *w, int32_t ms)
{
    struct w32 *s = st(w);
    if (s->modal) return; /* the OS loop already pumps; never nest a pump inside it */
    s->size_received = false;
    pump();
    if (w->count || s->size_received || atomic_load(&w->wake_pending) || ms == 0) return;
    MsgWaitForMultipleObjectsEx(0, NULL, ms < 0 ? INFINITE : (DWORD)ms,
                                QS_ALLINPUT, MWMO_INPUTAVAILABLE);
    pump();
}

static void w32_wake(struct gui_window *w)
{
    struct w32 *s = st(w);
    if (s && s->hwnd) PostMessageW(s->hwnd, WM_GUI_WAKE, 0, 0);
}

static bool w32_present(struct gui_window *w, const struct gui_rect *rects, size_t n)
{
    struct w32 *s = st(w);
    if (!w->fb) return true;
    HDC dc = GetDC(s->hwnd);
    if (!dc) return false;
    bool ok = true;
    if (n == 0) ok = blit_frame(w, dc, (struct gui_rect){ 0, 0, w->fb_w, w->fb_h });
    for (size_t i = 0; i < n; i++) ok &= blit_frame(w, dc, rects[i]);
    /* The next paint writes directly into this DIB. Finish queued GDI reads first. */
    ok &= GdiFlush() != 0;
    ReleaseDC(s->hwnd, dc);
    return ok;
}

static bool w32_clip_set(struct gui_window *w, const char *utf8, size_t len)
{
    return gui_win32_clip_set(st(w)->hwnd, utf8, len);
}

static size_t w32_clip_get(struct gui_window *w, char *buf, size_t cap)
{
    return gui_win32_clip_get(st(w)->hwnd, buf, cap);
}

static void w32_title(struct gui_window *w, const char *utf8)
{
    wchar_t t[256];
    gui_win32_utf8_to_wide(utf8, strlen(utf8), t, 256);
    SetWindowTextW(st(w)->hwnd, t);
}

static void w32_cursor(struct gui_window *w, enum gui_cursor c)
{
    struct w32 *s = st(w);
    if (s->cursor == c) return;
    s->cursor = c;
    if (s->mouse_mode != GUI_MOUSE_NORMAL || !s->hwnd) return;
    POINT pt;
    RECT rc;
    if (GetCursorPos(&pt) && WindowFromPoint(pt) == s->hwnd &&
        ScreenToClient(s->hwnd, &pt) && GetClientRect(s->hwnd, &rc) && PtInRect(&rc, pt))
        set_client_cursor(s);
}

static bool w32_mouse_mode(struct gui_window *w, enum gui_mouse_mode m)
{
    struct w32 *s = st(w);
    bool hide = m != GUI_MOUSE_NORMAL;
    if (hide != s->cursor_hidden) {
        ShowCursor(hide ? FALSE : TRUE);
        s->cursor_hidden = hide;
    }
    if (m == GUI_MOUSE_RELATIVE) {
        if (!s->raw_registered) {
            RAWINPUTDEVICE rid = { 1, 2, 0, s->hwnd };
            if (!RegisterRawInputDevices(&rid, 1, sizeof(rid))) return false;
            s->raw_registered = true;
        }
        RECT rc;
        POINT tl = { 0, 0 };
        GetClientRect(s->hwnd, &rc);
        ClientToScreen(s->hwnd, &tl);
        rc.left += tl.x; rc.right += tl.x; rc.top += tl.y; rc.bottom += tl.y;
        ClipCursor(&rc);
    } else if (s->mouse_mode == GUI_MOUSE_RELATIVE) {
        ClipCursor(NULL);
    }
    s->mouse_mode = m;
    return true;
}

static bool w32_fullscreen(struct gui_window *w, bool on)
{
    struct w32 *s = st(w);
    if (on == s->fullscreen) return true;
    if (on) {
        MONITORINFO mi;
        memset(&mi, 0, sizeof(mi));
        mi.cbSize = sizeof(mi);
        s->saved.length = sizeof(s->saved);
        s->saved_style = (DWORD)GetWindowLongPtrW(s->hwnd, GWL_STYLE);
        if (!GetWindowPlacement(s->hwnd, &s->saved) ||
            !GetMonitorInfoW(MonitorFromWindow(s->hwnd, MONITOR_DEFAULTTONEAREST), &mi))
            return false;
        SetWindowLongPtrW(s->hwnd, GWL_STYLE, (LONG_PTR)((s->saved_style & ~(DWORD)WS_OVERLAPPEDWINDOW) | WS_POPUP));
        SetWindowPos(s->hwnd, HWND_TOP, mi.rcMonitor.left, mi.rcMonitor.top,
                     mi.rcMonitor.right - mi.rcMonitor.left,
                     mi.rcMonitor.bottom - mi.rcMonitor.top,
                     SWP_NOOWNERZORDER | SWP_FRAMECHANGED);
    } else {
        SetWindowLongPtrW(s->hwnd, GWL_STYLE, (LONG_PTR)s->saved_style);
        SetWindowPlacement(s->hwnd, &s->saved);
        SetWindowPos(s->hwnd, NULL, 0, 0, 0, 0,
                     SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOOWNERZORDER | SWP_FRAMECHANGED);
    }
    if (w->geometry_pending)
        (void)gui_geometry_apply(w, w->pending_w, w->pending_h, w->pending_scale);
    s->fullscreen = on;
    return true;
}

const struct gui_backend_ops gui_backend_win32 = {
    .open = w32_open, .close = w32_close, .wait_native = w32_wait,
    .wake = w32_wake, .resize_frame = w32_resize_frame, .present = w32_present, .clip_set = w32_clip_set,
    .clip_get = w32_clip_get, .set_title = w32_title, .set_cursor = w32_cursor,
    .set_mouse_mode = w32_mouse_mode, .set_fullscreen = w32_fullscreen,
    .gl_make_current = gui_win32_gl_make_current, .gl_swap = gui_win32_gl_swap,
    .gl_interval = gui_win32_gl_interval, .gl_proc = gui_win32_gl_proc,
};
#else
typedef int gui_window_win32_not_built; /* Windows-only translation unit */
#endif
