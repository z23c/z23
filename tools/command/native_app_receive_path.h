/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * purpose: Validate Windows drive paths at the app.receive boundary. */
#ifndef ZCL_NATIVE_APP_RECEIVE_PATH_H
#define ZCL_NATIVE_APP_RECEIVE_PATH_H

#include <stdbool.h>

#if defined(_WIN32)
#include "platform/directory_transaction.h"
#include "platform/windows_path.h"

static inline bool app_receive_device_digit(const char *suffix)
{
    if (suffix[0] >= '1' && suffix[0] <= '9') return suffix[1] == 0;
    /* Windows also reserves COM and LPT with superscript 1, 2 or 3. */
    return !strcmp(suffix, "\xc2\xb9") || !strcmp(suffix, "\xc2\xb2") ||
           !strcmp(suffix, "\xc2\xb3");
}

static inline bool app_receive_device_name(const char *leaf, size_t len)
{
    static const char *const reserved[] = {
        "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$", "CLOCK$",
    };
    char stem[8];
    size_t n = 0;
    while (n < len && leaf[n] != '.') ++n;
    while (n && leaf[n - 1] == ' ') --n;
    if (n >= sizeof(stem)) return false;
    for (size_t i = 0; i < n; ++i) {
        char c = leaf[i];
        stem[i] = c >= 'a' && c <= 'z' ? (char)(c - ('a' - 'A')) : c;
    }
    stem[n] = 0;
    for (size_t i = 0; i < sizeof(reserved) / sizeof(reserved[0]); ++i)
        if (!strcmp(stem, reserved[i])) return true;
    return n > 3 && (!memcmp(stem, "COM", 3) || !memcmp(stem, "LPT", 3)) &&
           app_receive_device_digit(stem + 3);
}

static inline bool app_receive_windows_leaf(const char *leaf, size_t len)
{
    if (!len || len > PLATFORM_DIRECTORY_CHILD_LEAF_MAX ||
        leaf[len - 1] == ' ' || leaf[len - 1] == '.') return false;
    for (size_t i = 0; i < len; ++i) {
        unsigned char c = (unsigned char)leaf[i];
        if (c < 32 || strchr("<>:\"/\\|?*", c)) return false;
    }
    return !app_receive_device_name(leaf, len);
}

static inline bool app_receive_drive_prefix(const char *path)
{
    char drive = path[0];
    return ((drive >= 'A' && drive <= 'Z') || (drive >= 'a' && drive <= 'z')) &&
           path[1] == ':' && zcl_windows_path_separator(path[2]);
}

static inline bool app_receive_absolute_path(const char *path, bool allow_drive_root)
{
    if (!app_receive_drive_prefix(path) || !zcl_windows_path_utf8_valid(path)) return false;
    const char *part = path + 3;
    if (!*part) return allow_drive_root;
    for (;;) {
        size_t n = strcspn(part, "/\\");
        if (!app_receive_windows_leaf(part, n)) return false;
        if (!part[n]) return true;
        part += n + 1;
    }
}
#else
static inline bool app_receive_absolute_path(const char *path, bool allow_drive_root)
{
    (void)allow_drive_root;
    return path[0] == '/';
}
#endif
#endif
