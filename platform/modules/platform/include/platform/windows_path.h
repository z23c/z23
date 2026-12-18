/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: Convert UTF-8 Windows paths to wide, long-path-capable form. */
#ifndef ZCL_PLATFORM_WINDOWS_PATH_H
#define ZCL_PLATFORM_WINDOWS_PATH_H

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include <limits.h>
#include <stdbool.h>
#include <stddef.h>
#include <string.h>
#include <wchar.h>

static inline bool platform_windows_copy_utf8(const wchar_t *wide, char *out, size_t capacity)
{
    return wide && out && capacity && capacity <= INT_MAX &&
           WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, wide, -1,
                               out, (int)capacity, NULL, NULL) > 0;
}

/* A component that is exactly "." or "..". The \\?\ prefix disables the
 * Win32 normalization that would otherwise collapse these, and
 * CreateDirectoryW then returns ERROR_INVALID_NAME instead of
 * ERROR_ALREADY_EXISTS. */
static inline bool platform_windows_dot_component(const wchar_t *path)
{
    const wchar_t *p = path;
    while (*p) {
        while (*p == L'\\')
            p++;
        if (!*p)
            break;
        const wchar_t *start = p;
        while (*p && *p != L'\\')
            p++;
        size_t n = (size_t)(p - start);
        if ((n == 1 && start[0] == L'.') ||
            (n == 2 && start[0] == L'.' && start[1] == L'.'))
            return true;
    }
    return false;
}

static inline bool platform_windows_prefix_extended(wchar_t *path,
                                                    DWORD chars)
{
    if (wcsncmp(path, L"\\\\?\\", 4) == 0)
        return true;
    if (path[0] == L'\\' && path[1] == L'\\') {
        if ((size_t)chars + 6 >= 32768)
            return false;
        memmove(path + 8, path + 2,
                ((size_t)chars - 2u + 1u) * sizeof(wchar_t));
        wmemcpy(path, L"\\\\?\\UNC\\", 8);
        return true;
    }
    if (path[0] && path[1] == L':' && path[2] == L'\\') {
        if ((size_t)chars + 4 >= 32768)
            return false;
        memmove(path + 4, path, ((size_t)chars + 1u) * sizeof(wchar_t));
        wmemcpy(path, L"\\\\?\\", 4);
        return true;
    }
    return true;
}

static inline bool platform_windows_copy_prefixed(const wchar_t *plain, int n,
                                                  bool drive, bool unc, wchar_t out[32768])
{
    if (unc) {
        if ((size_t)n + 6 >= 32768) return false;
        wmemcpy(out, L"\\\\?\\UNC\\", 8);
        wmemcpy(out + 8, plain + 2, (size_t)n - 2);
        return true;
    }
    if (drive) {
        if ((size_t)n + 4 >= 32768) return false;
        wmemcpy(out, L"\\\\?\\", 4);
        wmemcpy(out + 4, plain, (size_t)n);
        return true;
    }
    wmemcpy(out, plain, (size_t)n);
    return true;
}
static inline bool platform_windows_wide_path(const char *utf8,
                                              wchar_t out[32768])
{
    if (!utf8 || !utf8[0]) return false;
    wchar_t plain[32768];
    int n = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, utf8, -1,
                                plain, 32768);
    if (n <= 0) return false;
    for (int i = 0; i < n - 1; i++)
        if (plain[i] == L'/') plain[i] = L'\\';
    if (wcsncmp(plain, L"\\\\?\\", 4) == 0) {
        wmemcpy(out, plain, (size_t)n);
        return true;
    }
    bool drive = plain[0] && plain[1] == L':' && plain[2] == L'\\';
    bool unc = plain[0] == L'\\' && plain[1] == L'\\';
    /* Collapse "." and ".." before the prefix. GetFullPathNameW does
     * that lexically and does not follow reparse points. Paths with no
     * such component keep the historical prefix so a long path or a
     * trailing dot is unchanged. */
    if ((drive || unc) && platform_windows_dot_component(plain)) {
        DWORD full_n = GetFullPathNameW(plain, 32768, out, NULL);
        if (full_n == 0 || full_n >= 32768)
            return false;
        return platform_windows_prefix_extended(out, full_n);
    }
    return platform_windows_copy_prefixed(plain, n, drive, unc, out);
}

/* Strict UTF-8 validity (the byte-domain image of MB_ERR_INVALID_CHARS:
 * rejects overlongs, surrogates, and code points past U+10FFFF). */
static inline bool zcl_windows_path_utf8_lead(unsigned c, size_t *need,
                                               unsigned *lo, unsigned *hi)
{
    if (c >= 0xC2u && c <= 0xDFu) {
        *need = 1;
    } else if (c >= 0xE0u && c <= 0xEFu) {
        *need = 2;
        *lo = c == 0xE0u ? 0xA0u : 0x80u;
        *hi = c == 0xEDu ? 0x9Fu : 0xBFu;
    } else if (c >= 0xF0u && c <= 0xF4u) {
        *need = 3;
        *lo = c == 0xF0u ? 0x90u : 0x80u;
        *hi = c == 0xF4u ? 0x8Fu : 0xBFu;
    } else {
        return false;
    }
    return true;
}
static inline bool zcl_windows_path_utf8_valid(const char *s)
{
    const unsigned char *p = (const unsigned char *)s;
    while (*p) {
        unsigned c = *p;
        size_t need = 0;
        unsigned lo = 0x80u, hi = 0xBFu;
        if (c < 0x80u) {
            p++;
            continue;
        }
        if (!zcl_windows_path_utf8_lead(c, &need, &lo, &hi)) return false;
        p++;
        for (size_t i = 0; i < need; i++, p++) {
            unsigned d = *p;
            unsigned l = i == 0 ? lo : 0x80u;
            unsigned h = i == 0 ? hi : 0xBFu;
            if (d < l || d > h)
                return false;
        }
    }
    return true;
}

static inline bool zcl_windows_path_separator(char c)
{
    return c == '\\' || c == '/';
}
static inline void zcl_windows_path_prefix(const char *utf8, size_t n,
                                           const char **prefix, size_t *prefix_len, size_t *skip)
{
    bool bs0 = zcl_windows_path_separator(utf8[0]);
    bool bs1 = n >= 2 && zcl_windows_path_separator(utf8[1]);
    bool bs2 = n >= 3 && zcl_windows_path_separator(utf8[2]);
    bool bs3 = n >= 4 && zcl_windows_path_separator(utf8[3]);
    if (n >= 4 && bs0 && bs1 && utf8[2] == '?' && bs3) {
        /* Already extended. */
    } else if (n >= 2 && bs0 && bs1) {
        *prefix = "\\\\?\\UNC\\";
        *prefix_len = 8;
        *skip = 2;
    } else if (n >= 3 && utf8[1] == ':' && bs2) {
        *prefix = "\\\\?\\";
        *prefix_len = 4;
    }
}
/* UTF-8 form of platform_windows_wide_path for CRT fopen/open callers.
 * Rewrites '/' to '\\', extends a drive-absolute path with `\\?\` and a
 * UNC path with `\\?\UNC\`, and leaves an already-extended path extended.
 * Returns false on null, empty, invalid UTF-8, or when `out` is too small.
 * Callers try the original path first and use this only after that open
 * fails, so a short path that already succeeded is unchanged. */
static inline bool platform_windows_extended_utf8(const char *utf8,
                                                  char *out, size_t out_size)
{
    if (!utf8 || !utf8[0] || !out || out_size == 0)
        return false;
    if (!zcl_windows_path_utf8_valid(utf8))
        return false;
    size_t n = strlen(utf8);
    const char *prefix = "";
    size_t prefix_len = 0;
    size_t skip = 0;
    zcl_windows_path_prefix(utf8, n, &prefix, &prefix_len, &skip);
    if (prefix_len + (n - skip) + 1u > out_size)
        return false;
    memcpy(out, prefix, prefix_len);
    for (size_t i = 0; i <= n - skip; i++) {
        char c = utf8[skip + i];
        out[prefix_len + i] = c == '/' ? '\\' : c;
    }
    return true;
}
#endif

#endif
