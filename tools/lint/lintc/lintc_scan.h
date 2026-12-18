/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: complete, alphabetically sorted name lists for lint walkers. */
#ifndef LINTC_SCAN_H
#define LINTC_SCAN_H

#include <dirent.h>
#include "lintc_path.h"

#if defined(_WIN32)
#include <limits.h>
#include <stdint.h>
#include <stdlib.h>

/* Keep every entry, including reparse points. The caller decides which
 * names to visit. Only d_name is consumed by these gates. */
struct lint_scan_list {
    struct dirent **names;
    size_t count, capacity;
};

static inline int lint_scan_order(const void *a, const void *b)
{
    struct dirent *const *x = a, *const *y = b;
    return strcoll((*x)->d_name, (*y)->d_name);
}

static inline int lint_scan_add(struct lint_scan_list *list,
                                const FILE_ID_BOTH_DIR_INFO *entry)
{
    if (list->count == list->capacity) {
        size_t cap = list->capacity ? list->capacity * 2 : 32;
        if (cap > INT_MAX || cap > SIZE_MAX / sizeof(*list->names))
            return EOVERFLOW;
        void *p = realloc(list->names, cap * sizeof(*list->names)); // raw-alloc-ok:lint-runtime
        if (!p)
            return ENOMEM;
        list->names = p;
        list->capacity = cap;
    }
    struct dirent *name = calloc(1, sizeof(*name)); // raw-alloc-ok:lint-runtime
    if (!name)
        return ENOMEM;
    int n = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, entry->FileName,
        (int)(entry->FileNameLength / sizeof(wchar_t)), name->d_name,
        (int)sizeof(name->d_name) - 1, NULL, NULL);
    if (!n) {
        int error = GetLastError() == ERROR_INSUFFICIENT_BUFFER ? ENAMETOOLONG : EILSEQ;
        free(name);
        return error;
    }
    if ((size_t)n != strlen(name->d_name) || strpbrk(name->d_name, "\\/:") ||
        !lint_path_spelling_ok(name->d_name) || strcoll(name->d_name, name->d_name)) {
        free(name);
        return EILSEQ;
    }
    list->names[list->count++] = name;
    return 0;
}

static inline int lint_scan_page(struct lint_scan_list *list, BYTE *buf, size_t size)
{
    const size_t header = offsetof(FILE_ID_BOTH_DIR_INFO, FileName);
    for (;;) {
        if (size < header)
            return EIO;
        const FILE_ID_BOTH_DIR_INFO *e = (const FILE_ID_BOTH_DIR_INFO *)buf;
        size_t bytes = e->FileNameLength, next = e->NextEntryOffset;
        if (!bytes || bytes % sizeof(wchar_t) || bytes > size - header ||
            (next && (next % alignof(FILE_ID_BOTH_DIR_INFO) ||
                      next < header + bytes || next > size - header)))
            return EIO;
        int error = lint_scan_add(list, e);
        if (error || !next)
            return error;
        buf += next;
        size -= next;
    }
}

static inline int lint_scan_read(HANDLE h, struct lint_scan_list *list)
{
    BY_HANDLE_FILE_INFORMATION info;
    if (!GetFileInformationByHandle(h, &info))
        return EIO;
    if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)
        return ELOOP;
    if (!(info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY))
        return ENOTDIR;
    alignas(FILE_ID_BOTH_DIR_INFO) BYTE buf[16384];
    for (;;) {
        memset(buf, 0, sizeof buf);
        if (!GetFileInformationByHandleEx(h, FileIdBothDirectoryInfo, buf, sizeof buf))
            return GetLastError() == ERROR_NO_MORE_FILES ? 0 : EIO;
        int error = lint_scan_page(list, buf, sizeof buf);
        if (error)
            return error;
    }
}
#endif

/* Same caller ownership as scandir(dir, out, NULL, alphasort). On Windows
 * retain one directory handle throughout and never publish a partial list. */
#if defined(_WIN32)
/* Release the wide path and enumeration page before visiting children. */
[[maybe_unused]] static __declspec(noinline) int lint_scan_names(const char *dir, struct dirent ***out)
#else
static inline int lint_scan_names(const char *dir, struct dirent ***out)
#endif
{
#if defined(_WIN32)
    *out = NULL;
    wchar_t wide[32768];
    if (!lint_path_spelling_ok(dir) || !platform_windows_wide_path(dir, wide)) {
        errno = EINVAL;
        return -1;
    }
    HANDLE h = CreateFileW(wide, FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        DWORD error = GetLastError();
        errno = lint_path_open_error(wide, error);
        return -1;
    }
    struct lint_scan_list list = {0};
    int error = lint_scan_read(h, &list);
    if (!CloseHandle(h))
        error = EIO;
    if (error) {
        for (size_t i = 0; i < list.count; i++)
            free(list.names[i]);
        free(list.names);
        errno = error;
        return -1;
    }
    if (list.count > 1)
        qsort(list.names, list.count, sizeof(*list.names), lint_scan_order);
    *out = list.names;
    return (int)list.count;
#else
    return scandir(dir, out, NULL, alphasort);
#endif
}
#endif
