/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: one canonical identity string per path, even for a path that does
 * not exist yet, so process-local database-ownership registries
 * (database.c, database_owner_lease.c) key on the resource realpath() would
 * resolve to rather than the caller's original spelling. See below for the
 * Darwin /tmp-vs-/private/tmp case this exists to collapse. */
#ifndef ZCL_PLATFORM_PATH_COMPAT_H
#define ZCL_PLATFORM_PATH_COMPAT_H

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* True only for a fully qualified filesystem path.  A single leading slash
 * or backslash is drive-relative on Win32 and therefore is not an authority
 * boundary.  Device namespaces are refused; callers use ordinary drive or
 * UNC paths and let the Windows platform layer add any long-path prefix. */
static inline bool platform_path_separator(char c)
{
    return c == '\\' || c == '/';
}
static inline bool platform_path_drive_absolute(const char *path)
{
    bool drive = ((path[0] >= 'A' && path[0] <= 'Z') ||
                  (path[0] >= 'a' && path[0] <= 'z')) &&
                 path[1] == ':' &&
                 (path[2] == '\\' || path[2] == '/');
    return drive;
}
#if defined(_WIN32)
static inline bool platform_path_unc_absolute(const char *path)
{
    if (!(platform_path_separator(path[0]) && platform_path_separator(path[1])))
        return false;
    const char *server = path + 2;
    if (!server[0] || server[0] == '?' || server[0] == '.') return false;
    const char *separator = server;
    while (*separator && !platform_path_separator(*separator))
        ++separator;
    if (separator == server || !separator[0]) return false;
    const char *share = separator + 1;
    if (!share[0] || platform_path_separator(share[0])) return false;
    return true;
}
#endif
static inline bool platform_path_is_absolute(const char *path)
{
    if (!path || !path[0]) return false;
#if defined(_WIN32)
    return platform_path_drive_absolute(path) || platform_path_unc_absolute(path);
#else
    return path[0] == '/';
#endif
}

static inline bool platform_path_has_control_bytes(const char *path)
{
    for (const unsigned char *byte = (const unsigned char *)path; *byte; ++byte) {
        if (*byte < 0x20 || *byte == 0x7f) return true;
    }
    return false;
}

/* Local paths at an application boundary. Select the path syntax explicitly
 * so both forms can be checked on either host. */
static inline bool platform_path_is_local_absolute(const char *path, bool windows)
{
    if (!path || !(windows ? platform_path_drive_absolute(path) : path[0] == '/') ||
        platform_path_has_control_bytes(path))
        return false;
    const char *separators = windows ? "/\\" : "/";
    const char *part = path + (windows ? 3 : 1);
    while (*part) {
        part += strspn(part, separators);
        size_t length = strcspn(part, separators);
        if (length == 2 && part[0] == '.' && part[1] == '.') return false;
        /* Win32 can normalize these suffixes away. */
        if (windows && length && (part[length - 1] == ' ' || part[length - 1] == '.'))
            return false;
        part += length;
    }
    return true;
}

static inline bool platform_path_is_native_local_absolute(const char *path)
{
#if defined(_WIN32)
    return platform_path_is_local_absolute(path, true);
#else
    return platform_path_is_local_absolute(path, false);
#endif
}

#if defined(__APPLE__)
static inline bool platform_path_apple_identity(char *out, size_t out_size,
                                                 const char *path, bool *handled)
{
    *handled = false;
    if (strcmp(path, ":memory:") != 0) {
        char resolved[4096];
        if (realpath(path, resolved)) {
            *handled = true;
            int written = snprintf(out, out_size, "%s", resolved);
            return written >= 0 && (size_t)written < out_size;
        }
        if (errno == ENOENT) {
            char directory[4096];
            const char *leaf = path;
            const char *slash = strrchr(path, '/');
            if (slash) {
                size_t directory_len = (size_t)(slash - path);
                if (directory_len == 0) directory_len = 1;
                if (directory_len >= sizeof(directory)) { *handled = true; return false; }
                memcpy(directory, path, directory_len);
                directory[directory_len] = '\0';
                leaf = slash + 1;
            } else {
                memcpy(directory, ".", 2);
            }
            if (leaf[0] && realpath(directory, resolved)) {
                *handled = true;
                int written = snprintf(out, out_size, "%s/%s", resolved, leaf);
                return written >= 0 && (size_t)written < out_size;
            }
        }
    }
    return false;
}
#endif
/* Darwin exposes /tmp through /private/tmp. Normalize an existing path, or
 * the parent of a not-yet-created path, so process-local ownership registries
 * do not treat those spellings as different resources. */
static inline bool platform_path_identity(char *out, size_t out_size,
                                          const char *path)
{
    if (!out || out_size == 0 || !path || !path[0]) return false;
#if defined(__APPLE__)
    bool handled;
    bool result = platform_path_apple_identity(out, out_size, path, &handled);
    if (handled) return result;
#endif
#if defined(_WIN32)
    /* Windows likewise admits several spellings of one file: /tmp/x,
     * C:\tmp\x, C:/tmp/x, relative forms.  SQLite reports db filenames in
     * its own resolved form, so a re-open through sqlite3_db_filename()
     * must key to the same identity as the caller's original spelling.
     * _fullpath() is lexical (works for not-yet-created paths) and always
     * returns an absolute backslash form; GetFullPathName is what SQLite's
     * win32 VFS applies to every path it opens. */
    if (strcmp(path, ":memory:") != 0) {
        char resolved[4096];
        if (_fullpath(resolved, path, sizeof(resolved))) {
            int written = snprintf(out, out_size, "%s", resolved);
            return written >= 0 && (size_t)written < out_size;
        }
    }
#endif
    int written = snprintf(out, out_size, "%s", path);
    return written >= 0 && (size_t)written < out_size;
}

#endif
