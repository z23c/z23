/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: implementation of platform/temp_directory.h. Both arms differ in
 * exactly one thing — where the OS keeps its temporary directory — and share
 * the create itself, which is platform_private_directory_create(): mkdir(2)
 * with 0700 plus an owner/mode re-validation on POSIX, CreateDirectoryW()
 * with an owner+SYSTEM-only descriptor plus a live-handle ACL re-validation
 * on Windows. Both of those fail with EEXIST rather than adopting an
 * existing directory, which is what makes this create atomic: the create
 * call IS the existence test, so there is no window between the two for
 * another process to plant the name. */
#include "base/hex.h"
#include "platform/temp_directory.h"

#include "platform/private_directory.h"
#include "platform/rng.h"

#include <errno.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

/* Leave the prefix, the separator, the 18-digit leaf and the terminator room
 * inside PLATFORM_TEMP_PATH_MAX, so a base that would not fit is rejected
 * here rather than silently truncated into a shorter, colliding path. */
#define TEMP_DIRECTORY_BASE_MAX \
    (PLATFORM_TEMP_PATH_MAX - PLATFORM_TEMP_PREFIX_MAX - 24u)

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#define TEMP_DIRECTORY_SEPARATOR '\\'

static bool temp_directory_base(char *out, size_t cap)
{
    wchar_t wide[MAX_PATH + 1];
    DWORD count = (DWORD)(sizeof(wide) / sizeof(wide[0]));
    DWORD len = GetTempPathW(count, wide);
    if (len == 0 || len >= count || cap > (size_t)INT_MAX) return false;
    return WideCharToMultiByte(CP_UTF8, 0, wide, -1, out, (int)cap, NULL,
                               NULL) > 0;
}

#else
#include <stdlib.h>

#define TEMP_DIRECTORY_SEPARATOR '/'

static bool temp_directory_base(char *out, size_t cap)
{
    const char *base = getenv("TMPDIR");
    /* A relative or empty TMPDIR is not a temporary directory; refusing to
     * honour one keeps a hostile environment from steering the scratch tree
     * into the process working directory. */
    if (!base || base[0] != '/') base = "/tmp";
    int written = snprintf(out, cap, "%s", base);
    return written > 0 && (size_t)written < cap;
}
#endif

static bool temp_directory_invalid_argument(void)
{
    errno = EINVAL;
#if defined(_WIN32)
    SetLastError(ERROR_INVALID_PARAMETER);
#endif
    return false;
}

/* Clear the output path up front, then validate the prefix and the buffer. */
static bool temp_directory_arguments_valid(const char *name_prefix,
                                           char *out_path, size_t out_cap)
{
    if (out_path && out_cap) out_path[0] = '\0';
    if (!name_prefix || !name_prefix[0] || !out_path || out_cap == 0)
        return false;
    if (strlen(name_prefix) > PLATFORM_TEMP_PREFIX_MAX ||
        strchr(name_prefix, '/') || strchr(name_prefix, '\\'))
        return false;
    return true;
}

/* Trim trailing '/' and '\\' characters off the base path in place. */
static size_t temp_directory_trim_separators(char *base, size_t base_len)
{
    while (base_len > 1 &&
           (base[base_len - 1] == '/' || base[base_len - 1] == '\\'))
        base[--base_len] = '\0';
    return base_len;
}

/* Copy the created path out, or try to undo the create when it does not fit. */
static bool temp_directory_publish_path(char *out_path, size_t out_cap,
                                        const char *candidate)
{
    int copied = snprintf(out_path, out_cap, "%s", candidate);
    if (copied > 0 && (size_t)copied < out_cap) return true;
    /* The caller's buffer cannot hold the path we just created, so
     * it could never remove it. Remove it here and fail. */
    (void)platform_private_directory_remove_empty(candidate);
    out_path[0] = '\0';
    errno = ENAMETOOLONG;
    return false;
}

static bool temp_directory_create_under(const char *root, const char *name_prefix,
                                        char *out_path, size_t out_cap)
{
    if (!temp_directory_arguments_valid(name_prefix, out_path, out_cap)) {
        return temp_directory_invalid_argument();
    }
    char base[TEMP_DIRECTORY_BASE_MAX];
    int copied = root ? snprintf(base, sizeof(base), "%s", root) : -1;
    if (copied < 0 || (size_t)copied >= sizeof(base)) {
        errno = ENOENT;
        return false;
    }
    size_t base_len = temp_directory_trim_separators(base, strlen(base));
    if (base_len == 0) {
        errno = ENOENT;
        return false;
    }

    for (unsigned attempt = 0; attempt < 64u; attempt++) {
        /* Eight bytes of CSPRNG plus the attempt counter, hex-encoded as one
         * slice. The counter is not decoration: a deterministic simulator may
         * have installed a fixed rng_fill(), and without it every retry inside
         * one call would re-propose the one name that just collided. */
        uint8_t nonce[9];
        char leaf[sizeof(nonce) * 2u + 1u];
        if (!rng_fill(nonce, sizeof(nonce) - 1u)) {
            errno = EIO;
            return false;
        }
        nonce[sizeof(nonce) - 1u] = (uint8_t)attempt;
        zcl_hex_encode(nonce, sizeof(nonce), leaf);

        char candidate[PLATFORM_TEMP_PATH_MAX];
        int written = snprintf(candidate, sizeof(candidate), "%s%c%s%s",
                               base, TEMP_DIRECTORY_SEPARATOR, name_prefix,
                               leaf);
        if (written <= 0 || (size_t)written >= sizeof(candidate)) {
            errno = ENAMETOOLONG;
            return false;
        }
        errno = 0;
        if (platform_private_directory_create(candidate))
            return temp_directory_publish_path(out_path, out_cap,
                                               candidate);
        /* Only a name collision is retryable. A permission or IO failure is
         * reported as-is rather than burned through 64 identical attempts. */
        if (errno != EEXIST) return false;
    }
    errno = EEXIST;
    return false;
}

bool platform_temp_directory_create(const char *name_prefix, char *out_path,
                                    size_t out_cap)
{
    if (!temp_directory_arguments_valid(name_prefix, out_path, out_cap)) {
        return temp_directory_invalid_argument();
    }
    char base[TEMP_DIRECTORY_BASE_MAX];
    if (!temp_directory_base(base, sizeof(base))) {
        if (out_path && out_cap) out_path[0] = '\0';
        errno = ENOENT;
        return false;
    }
    return temp_directory_create_under(base, name_prefix, out_path, out_cap);
}

bool platform_temp_directory_create_under(const char *root, const char *name_prefix,
                                          char *out_path, size_t out_cap)
{
#if defined(_WIN32)
    bool absolute = root && ((strlen(root) >= 3 && root[1] == ':' &&
                    (root[2] == '\\' || root[2] == '/')) ||
                    (root[0] == '\\' && root[1] == '\\'));
#else
    bool absolute = root && root[0] == '/';
#endif
    if (!absolute) {
        if (out_path && out_cap) out_path[0] = '\0';
        return temp_directory_invalid_argument();
    }
    return temp_directory_create_under(root, name_prefix, out_path, out_cap);
}
