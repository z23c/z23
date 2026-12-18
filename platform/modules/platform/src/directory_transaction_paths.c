/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: retained private-directory path entry and durable file publication.
 * Native namespace primitives remain owned by directory_transaction.c. */
#include "platform/directory_transaction.h"
#if defined(_WIN32)
#include "platform/private_file.h"
#include "platform/windows_path.h"
#include "private_acl_internal.h"
#include <errno.h>
#include <fcntl.h>
#include <io.h>
#include <stdio.h>
#include <string.h>
#include <winternl.h>

#ifndef OBJ_DONT_REPARSE
#define OBJ_DONT_REPARSE 0x00001000L
#endif

typedef NTSTATUS (NTAPI *directory_nt_open_fn)(
    PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, PIO_STATUS_BLOCK, ULONG, ULONG);

static bool directory_dos_root(const wchar_t *path)
{
    wchar_t drive = path[0] | 0x20;
    return drive >= L'a' && drive <= L'z' && path[1] == L':' &&
           path[2] == L'\\';
}

static bool directory_confined_relative(const wchar_t *tail, wchar_t path[32768])
{
    while (wcsncmp(tail, L".\\", 2) == 0) tail += 2;
    if (wcschr(tail, L':') || tail[0] == L'\\' ||
        (wcscmp(tail, L".") && platform_windows_dot_component(tail)))
        return false;
    DWORD n = GetCurrentDirectoryW(32768, path);
    if (!n || n >= 32768 || !directory_dos_root(path)) return false;
    if (!*tail || !wcscmp(tail, L".")) return true;
    if (n + 1u + wcslen(tail) >= 32768) return false;
    if (path[n - 1] != L'\\') path[n++] = L'\\';
    wcscpy(path + n, tail);
    return true;
}

static bool directory_confined_path(const char *path, wchar_t full[32768])
{
    wchar_t raw[32768];
    if (!path || !*path || !MultiByteToWideChar(
            CP_UTF8, MB_ERR_INVALID_CHARS, path, -1, raw, 32768))
        return false;
    for (wchar_t *p = raw; *p; ++p)
        if (*p == L'/') *p = L'\\';
    bool extended = wcsncmp(raw, L"\\\\?\\", 4) == 0;
    const wchar_t *plain = raw + (extended ? 4 : 0);
    if (!directory_dos_root(plain))
        return !extended && directory_confined_relative(plain, full);
    if (plain[3] == L'\\' || platform_windows_dot_component(plain + 3) ||
        wcschr(plain + 3, L':'))
        return false;
    wcscpy(full, plain);
    return true;
}

static HANDLE directory_open_confined_tail(HANDLE root, wchar_t *tail)
{
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    FARPROC symbol = ntdll ? GetProcAddress(ntdll, "NtOpenFile") : NULL;
    directory_nt_open_fn open_file = NULL;
    static_assert(sizeof(open_file) == sizeof(symbol),
                  "Windows function pointer representations must match");
    memcpy(&open_file, &symbol, sizeof(open_file));
    if (!open_file) return INVALID_HANDLE_VALUE;
    USHORT bytes = (USHORT)(wcslen(tail) * sizeof(*tail));
    UNICODE_STRING name = {bytes, bytes, tail};
    OBJECT_ATTRIBUTES attributes;
    /* Resolve the original tail in one root-relative open. The object
     * attributes forbid reparsing any intermediate component, and the
     * file options let the private ACL check refuse a reparse at the leaf. */
    InitializeObjectAttributes(&attributes, &name,
        OBJ_CASE_INSENSITIVE | OBJ_DONT_REPARSE, root, NULL);
    HANDLE directory = INVALID_HANDLE_VALUE;
    IO_STATUS_BLOCK status = {0};
    NTSTATUS result = open_file(&directory,
        FILE_LIST_DIRECTORY | FILE_TRAVERSE | FILE_READ_ATTRIBUTES |
            READ_CONTROL | SYNCHRONIZE,
        &attributes, &status, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        FILE_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT |
            FILE_SYNCHRONOUS_IO_NONALERT);
    return result < 0 ? INVALID_HANDLE_VALUE : directory;
}

bool platform_directory_transaction_open_confined(
    struct platform_directory_transaction *d, const char *path)
{
    wchar_t full[32768];
    if (!d || d->native != UINTPTR_MAX || !directory_confined_path(path, full))
        return false;
    wchar_t root_path[] = L"\\\\?\\X:\\";
    root_path[4] = full[0];
    HANDLE directory = CreateFileW(root_path,
        FILE_LIST_DIRECTORY | FILE_TRAVERSE | FILE_READ_ATTRIBUTES | READ_CONTROL,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (directory == INVALID_HANDLE_VALUE) return false;
    BY_HANDLE_FILE_INFORMATION info;
    if (!GetFileInformationByHandle(directory, &info) ||
        (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) {
        CloseHandle(directory);
        return false;
    }
    if (full[3]) {
        HANDLE root = directory;
        directory = directory_open_confined_tail(root, full + 3);
        CloseHandle(root);
    }
    if (directory == INVALID_HANDLE_VALUE) return false;
    if (!platform_private_acl_validate_handle(directory, true)) {
        CloseHandle(directory);
        return false;
    }
    d->native = (uintptr_t)directory;
    return true;
}

bool platform_directory_transaction_parent(
    const char *path, struct platform_directory_transaction *parent,
    char leaf[PLATFORM_DIRECTORY_CHILD_LEAF_MAX + 1u]) {
    if (!parent || !leaf || !path || !path[0]) {
        errno = EINVAL;
        SetLastError(ERROR_INVALID_PARAMETER);
        return false;
    }
    char resolved[4096], directory[4096];
    if (!path || !platform_private_destination_resolve(path, resolved, sizeof(resolved),
                                                       directory, sizeof(directory))) {
        errno = EINVAL;
        return false;
    }
    const char *base = strrchr(resolved, '/'), *back = strrchr(resolved, '\\');
    if (!base || (back && back > base))
        base = back;
    base = base ? base + 1 : resolved;
    size_t len = strlen(base);
    if (!len || len > PLATFORM_DIRECTORY_CHILD_LEAF_MAX) {
        errno = EINVAL;
        return false;
    }
    memcpy(leaf, base, len + 1u);
    if (!platform_directory_transaction_open(parent, directory)) {
        errno = EPERM;
        return false;
    }
    return true;
}

int platform_directory_result_errno(enum platform_directory_result result) {
    switch (result) {
    case PLATFORM_DIRECTORY_OK:
        return 0;
    case PLATFORM_DIRECTORY_MISSING:
        return ENOENT;
    case PLATFORM_DIRECTORY_EXISTS:
        return EEXIST;
    case PLATFORM_DIRECTORY_REFUSED:
        return EPERM;
    case PLATFORM_DIRECTORY_INVALID:
        return EINVAL;
    case PLATFORM_DIRECTORY_IO:
    case PLATFORM_DIRECTORY_OUTCOME_UNKNOWN:
        return EIO;
    }
    return EIO;
}
int platform_directory_child_duplicate_fd(uintptr_t native, int flags) {
    HANDLE copy = INVALID_HANDLE_VALUE;
    if (!DuplicateHandle(GetCurrentProcess(), (HANDLE)native, GetCurrentProcess(),
                         &copy, 0, FALSE, DUPLICATE_SAME_ACCESS)) {
        errno = EIO;
        return -1;
    }
    int fd = _open_osfhandle((intptr_t)copy, flags | _O_BINARY | _O_NOINHERIT);
    if (fd < 0)
        CloseHandle(copy);
    return fd;
}

int platform_directory_transaction_read_fd(const char *path, bool private_owner_only) {
    struct platform_directory_transaction parent;
    struct platform_directory_child child;
    platform_directory_transaction_init(&parent);
    platform_directory_child_init(&child);
    int fd = -1;
    if (private_owner_only) {
        char leaf[PLATFORM_DIRECTORY_CHILD_LEAF_MAX + 1u];
        if (!platform_directory_transaction_parent(path, &parent, leaf))
            return -1;
        enum platform_directory_result result = platform_directory_child_open_result(
            &parent, leaf, false, false, &child, NULL);
        if (result == PLATFORM_DIRECTORY_OK)
            fd = platform_directory_child_duplicate_fd(child.native, _O_RDONLY);
        else
            errno = platform_directory_result_errno(result);
        platform_directory_child_close(&child);
        platform_directory_transaction_close(&parent);
        return fd;
    }
    wchar_t wide[32768];
    if (!platform_windows_wide_path(path, wide)) {
        errno = EINVAL;
        return -1;
    }
    HANDLE h = CreateFileW(wide, GENERIC_READ,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
                           OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        DWORD e = GetLastError();
        errno = e == ERROR_FILE_NOT_FOUND || e == ERROR_PATH_NOT_FOUND ? ENOENT : EIO;
        return -1;
    }
    BY_HANDLE_FILE_INFORMATION info;
    if (!GetFileInformationByHandle(h, &info) ||
        (info.dwFileAttributes &
         (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)))
        errno = EPERM;
    else
        fd = platform_directory_child_duplicate_fd((uintptr_t)h, _O_RDONLY);
    CloseHandle(h);
    return fd;
}

static bool atomic_write_arguments(const char *path, const void *data, size_t size) {
    if (!path || !path[0] || (!data && size)) {
        errno = EINVAL;
        SetLastError(ERROR_INVALID_PARAMETER);
        return false;
    }
    return true;
}

static bool atomic_temporary_leaf(const char *leaf, char *temporary, size_t capacity) {
    int count = snprintf(temporary, capacity, "%s.tmp.%lu", leaf,
                         (unsigned long)GetCurrentProcessId());
    if (count < 0 || (size_t)count >= capacity) {
        errno = ENAMETOOLONG;
        return false;
    }
    return true;
}

bool platform_directory_transaction_write_atomic(const char *path, const void *data,
                                                 size_t size) {
    if (!atomic_write_arguments(path, data, size)) return false;
    struct platform_directory_transaction parent;
    struct platform_directory_child child;
    platform_directory_transaction_init(&parent);
    platform_directory_child_init(&child);
    char leaf[PLATFORM_DIRECTORY_CHILD_LEAF_MAX + 1u];
    char temporary[PLATFORM_DIRECTORY_CHILD_LEAF_MAX + 1u];
    bool ok = platform_directory_transaction_parent(path, &parent, leaf) &&
              atomic_temporary_leaf(leaf, temporary, sizeof(temporary));
    if (ok) {
        enum platform_directory_result opened = platform_directory_child_open_result(
            &parent, temporary, true, false, &child, NULL);
        ok = opened == PLATFORM_DIRECTORY_OK;
        if (!ok)
            errno = platform_directory_result_errno(opened);
    }
    if (ok && (!platform_directory_child_write_exact(&child, data, size, 0) ||
               !platform_directory_child_flush(&child))) {
        errno = EIO;
        ok = false;
    }
    if (ok) {
        enum platform_directory_result moved = platform_directory_child_move_between(
            &parent, &child, &parent, leaf, false);
        ok = moved == PLATFORM_DIRECTORY_OK;
        if (!ok)
            errno = platform_directory_result_errno(moved);
        /* Unknown publication leaves both spellings observational. No cleanup. */
    }
    platform_directory_child_close(&child);
    platform_directory_transaction_close(&parent);
    return ok;
}

bool platform_directory_transaction_remove_tree(const char *path) {
    struct platform_directory_transaction parent, dir;
    struct platform_directory_child file;
    platform_directory_transaction_init(&parent);
    platform_directory_transaction_init(&dir);
    platform_directory_child_init(&file);
    char leaf[PLATFORM_DIRECTORY_CHILD_LEAF_MAX + 1u];
    bool ok = platform_directory_transaction_parent(path, &parent, leaf);
    enum platform_directory_result opened =
        ok ? platform_directory_transaction_open_child_namespace(&parent, leaf, false,
                                                                 &dir)
           : PLATFORM_DIRECTORY_REFUSED;
    if (opened == PLATFORM_DIRECTORY_MISSING)
        ok = true;
    else if (opened == PLATFORM_DIRECTORY_OK)
        ok = platform_directory_transaction_remove_retained(&dir, 0) &&
             platform_directory_transaction_flush(&parent);
    else if (ok) {
        opened = platform_directory_child_open_result(&parent, leaf, false, false,
                                                      &file, NULL);
        ok = opened == PLATFORM_DIRECTORY_MISSING ||
             (opened == PLATFORM_DIRECTORY_OK &&
              platform_directory_child_unlink(&parent, leaf, false));
    }
    platform_directory_child_close(&file);
    platform_directory_transaction_close(&dir);
    platform_directory_transaction_close(&parent);
    return ok;
}

bool platform_directory_transaction_replace_path(const char *staging,
                                                 const char *destination) {
    struct platform_directory_transaction from, to;
    struct platform_directory_child child;
    platform_directory_transaction_init(&from);
    platform_directory_transaction_init(&to);
    platform_directory_child_init(&child);
    char source[PLATFORM_DIRECTORY_CHILD_LEAF_MAX + 1u],
        target[PLATFORM_DIRECTORY_CHILD_LEAF_MAX + 1u];
    bool ok = platform_directory_transaction_parent(staging, &from, source) &&
              platform_directory_transaction_parent(destination, &to, target) &&
              platform_directory_child_open(&from, source, &child);
    if (ok)
        ok = platform_directory_child_move_between(&from, &child, &to, target, false) ==
             PLATFORM_DIRECTORY_OK;
    platform_directory_child_close(&child);
    platform_directory_transaction_close(&from);
    platform_directory_transaction_close(&to);
    return ok;
}
#else
typedef int platform_directory_transaction_paths_nonempty_translation_unit;
#endif
