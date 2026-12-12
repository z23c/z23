/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0.
 * Purpose: Read a lint input by its UTF-8 name without Windows text EOF. */
#ifndef LINTC_READ_REGULAR_H
#define LINTC_READ_REGULAR_H

#include <stdio.h>
#if defined(_WIN32)
#include <fcntl.h>
#include <io.h>
#include <stdint.h>
#include "lintc_path.h"
#endif

/* POSIX retains the original fopen semantics. On Windows validate and
 * retain the final disk handle through fclose. This does not pin ancestors. */
static inline FILE *lintc_read_regular(const char *file)
{
#if defined(_WIN32)
    wchar_t wide[32768];
    if (!lint_path_spelling_ok(file) || !platform_windows_wide_path(file, wide))
        return NULL;
    HANDLE h = CreateFileW(wide, GENERIC_READ, FILE_SHARE_READ, NULL,
                           OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (h == INVALID_HANDLE_VALUE) return NULL;
    BY_HANDLE_FILE_INFORMATION info;
    if (GetFileType(h) != FILE_TYPE_DISK || !GetFileInformationByHandle(h, &info)
        || (info.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT |
                                     FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_DEVICE))) {
        CloseHandle(h);
        return NULL;
    }
    int fd = _open_osfhandle((intptr_t)h, _O_RDONLY | _O_BINARY | _O_NOINHERIT);
    FILE *f = fd < 0 ? NULL : _fdopen(fd, "rb");
    if (fd < 0) CloseHandle(h);
    else if (!f) _close(fd);
    return f;
#else
    return fopen(file, "r");
#endif
}
#endif
