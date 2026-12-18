/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * Purpose: Win32 clipboard (CF_UNICODETEXT) and UTF-8 to UTF-16 conversion
 * used by the window backend. Split from window_win32.c to keep each file
 * small; compiles with and without UNICODE (every API is the W form). */
#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include <string.h>

#include "base/cleanse.h"
#include "base/safe_alloc.h"
#include "gui/backend_contract.h"
#include "gui_internal.h"

/* Always NUL-terminates out (cap >= 1); returns the UTF-16 unit count. */
int gui_win32_utf8_to_wide(const char *s, size_t len, wchar_t *out, int cap)
{
    if (cap < 1) return 0;
    out[0] = 0;
    if (!s || len > GUI_CLIP_CAP || len == 0) return 0;
    int n = MultiByteToWideChar(CP_UTF8, 0, s, (int)len, out, cap - 1);
    if (n < 0) n = 0;
    out[n] = 0;
    return n;
}

/* Windows clipboard ownership is global; clipboard history, RDP and other apps
 * briefly lock it on WM_CLIPBOARDUPDATE right after a write. Retry briefly. */
static bool open_clipboard_retry(HWND hwnd)
{
    for (int attempt = 0; attempt < 15; attempt++) {
        if (OpenClipboard(hwnd)) return true;
        if (GetLastError() != ERROR_ACCESS_DENIED) return false;
        Sleep(2);
    }
    return false;
}

static HGLOBAL clip_alloc(const wchar_t *wide, int n)
{
    HGLOBAL g = GlobalAlloc(GMEM_MOVEABLE, ((size_t)n + 1) * sizeof(wchar_t));
    if (!g) return NULL;
    void *p = GlobalLock(g);
    if (!p) {
        GlobalFree(g);
        return NULL;
    }
    memcpy(p, wide, ((size_t)n + 1) * sizeof(wchar_t));
    GlobalUnlock(g);
    return g;
}

bool gui_win32_clip_set(void *hwnd, const char *utf8, size_t len)
{
    if (len > GUI_CLIP_CAP) return false;
    wchar_t *wide = zcl_malloc((len + 1) * sizeof(wchar_t), "gui_clip_wide");
    if (!wide) return false;
    int n = len ? MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, utf8, (int)len,
                                     wide, (int)len) : 0;
    wide[n] = 0;
    HGLOBAL g = n || !len ? clip_alloc(wide, n) : NULL;
    free(wide);
    if (!g) return false;
    bool ok = false;
    if (open_clipboard_retry((HWND)hwnd)) {
        ok = EmptyClipboard() && SetClipboardData(CF_UNICODETEXT, g) != NULL;
        CloseClipboard();
    }
    if (!ok) GlobalFree(g);
    return ok;
}

static size_t clip_copy_wide(const wchar_t *wide, size_t units, char *buf, size_t cap)
{
    int bytes = WideCharToMultiByte(CP_UTF8, 0, wide, (int)units, NULL, 0, NULL, NULL);
    if (bytes <= 0) return 0;
    char *utf8 = zcl_malloc((size_t)bytes + 1, "gui_clip_utf8");
    if (!utf8) return 0;
    int n = WideCharToMultiByte(CP_UTF8, 0, wide, (int)units, utf8, bytes, NULL, NULL);
    size_t copied = 0;
    if (n > 0) copied = gpar_clip_copy(buf, cap, utf8, (size_t)n);
    memory_cleanse(utf8, (size_t)bytes + 1);
    free(utf8);
    return copied;
}

size_t gui_win32_clip_get(void *hwnd, char *buf, size_t cap)
{
    size_t out = 0;
    if (!buf || cap == 0) return 0;
    buf[0] = 0;
    if (!open_clipboard_retry((HWND)hwnd)) return 0;
    HANDLE h = GetClipboardData(CF_UNICODETEXT);
    const wchar_t *p = h ? (const wchar_t *)GlobalLock(h) : NULL;
    if (p) {
        size_t units = GlobalSize(h) / sizeof(wchar_t);
        if (units > GUI_CLIP_CAP) units = GUI_CLIP_CAP;
        size_t wl = wcsnlen(p, units);
        out = clip_copy_wide(p, wl, buf, cap);
        GlobalUnlock(h);
    }
    CloseClipboard();
    return out;
}
#else
typedef int gui_window_win32_clip_not_built; /* Windows-only translation unit */
#endif
