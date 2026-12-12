/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: classify the final entry for lint walkers without following it.
 * This is a metadata observation, never authority for a later mutation. */
#ifndef LINTC_PATH_H
#define LINTC_PATH_H

#include <errno.h>
#if defined(_WIN32)
#include "platform/windows_path.h"

/* Check the supplied spelling before the platform port can collapse dot
 * components. A trailing dot or space can silently select another entry. */
static inline bool lint_path_spelling_ok(const char *path)
{
    if (!path || !*path)
        return false;
    while (*path) {
        size_t n = strcspn(path, "/\\");
        if (n && path[n - 1] == ' ')
            return false;
        if (n && path[n - 1] == '.' && !(n == 1 || (n == 2 && path[0] == '.')))
            return false;
        path += n;
        if (*path)
            ++path;
    }
    return true;
}

/* PATH_NOT_FOUND also covers a file used as a directory. Only probe
 * ancestors on that failure, and only report absence for a missing entry. */
static inline int lint_path_open_error(wchar_t *wide, DWORD error)
{
    wchar_t *end = wide + wcslen(wide);
    while (error == ERROR_PATH_NOT_FOUND) {
        while (end > wide && end[-1] != L'\\')
            --end;
        while (end > wide && end[-1] == L'\\')
            --end;
        if (end == wide || end[-1] == L':')
            break;
        *end = L'\0';
        DWORD attr = GetFileAttributesW(wide);
        if (attr != INVALID_FILE_ATTRIBUTES)
            return attr & FILE_ATTRIBUTE_DIRECTORY ? EACCES : ENOTDIR;
        error = GetLastError();
    }
    if (error == ERROR_FILE_NOT_FOUND)
        return ENOENT;
    return error == ERROR_DIRECTORY ? ENOTDIR : EACCES;
}

#else
#include <sys/stat.h>
#endif

enum lint_path_kind {
    LINT_PATH_OTHER,
    LINT_PATH_REGULAR,
    LINT_PATH_DIRECTORY,
    LINT_PATH_LINK
};

/* Like lstat, a dangling link is present. Only a missing path sets ENOENT.
 * Keep link classification distinct from both directory and regular file. */
#if defined(_WIN32)
/* Keep the wide path buffer out of every recursive walker frame. */
[[maybe_unused]] static __declspec(noinline) int lint_path_classify(const char *path, enum lint_path_kind *kind)
#else
static inline int lint_path_classify(const char *path, enum lint_path_kind *kind)
#endif
{
    *kind = LINT_PATH_OTHER;
#if defined(_WIN32)
    wchar_t wide[32768];
    if (!lint_path_spelling_ok(path) || !platform_windows_wide_path(path, wide)) {
        errno = EINVAL;
        return -1;
    }
    HANDLE h = CreateFileW(wide, FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
        OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        DWORD error = GetLastError();
        errno = lint_path_open_error(wide, error);
        return -1;
    }
    BY_HANDLE_FILE_INFORMATION info;
    int ok = GetFileType(h) == FILE_TYPE_DISK && GetFileInformationByHandle(h, &info);
    if (!CloseHandle(h) || !ok) {
        errno = EIO;
        return -1;
    }
    DWORD attr = info.dwFileAttributes;
    if (attr & FILE_ATTRIBUTE_REPARSE_POINT)
        *kind = LINT_PATH_LINK;
    else if (attr & FILE_ATTRIBUTE_DIRECTORY)
        *kind = LINT_PATH_DIRECTORY;
    else if (!(attr & FILE_ATTRIBUTE_DEVICE))
        *kind = LINT_PATH_REGULAR;
#else
    struct stat st;
    if (lstat(path, &st) != 0)
        return -1;
    if (S_ISLNK(st.st_mode))
        *kind = LINT_PATH_LINK;
    else if (S_ISDIR(st.st_mode))
        *kind = LINT_PATH_DIRECTORY;
    else if (S_ISREG(st.st_mode))
        *kind = LINT_PATH_REGULAR;
#endif
    return 0;
}

#endif
