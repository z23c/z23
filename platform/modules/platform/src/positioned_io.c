/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: the two implementations behind platform/positioned_io.h --
 * pwrite on POSIX, an OVERLAPPED WriteFile on Windows. Neither touches the
 * descriptor's own file pointer. */
#include "platform/positioned_io.h"

#include <limits.h>
#include <stdbool.h>

static bool positioned_range_valid(uint64_t offset, size_t size, uint64_t limit)
{
    return offset <= limit && size <= limit - offset;
}

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <winternl.h>
#include <io.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>

#if defined(__MINGW32__) && defined(_UCRT)
/* MinGW's UCRT import library exports this even when stdlib.h omits it. */
extern _invalid_parameter_handler __cdecl
_set_thread_local_invalid_parameter_handler(_invalid_parameter_handler handler);
#endif

static bool positioned_windows_valid(int fd, const void *data, size_t size,
                                     uint64_t offset)
{
    if (fd >= 0 && (data || !size) && size <= UINT32_MAX &&
        positioned_range_valid(offset, size, INT64_MAX)) return true;
    SetLastError(ERROR_INVALID_PARAMETER);
    return false;
}

#if defined(_MSC_VER) || defined(_UCRT)
static void __cdecl positioned_invalid_fd(
    const wchar_t *expression, const wchar_t *function, const wchar_t *file,
    unsigned int line, uintptr_t reserved)
{
    (void)expression;
    (void)function;
    (void)file;
    (void)line;
    (void)reserved;
}
#endif

typedef NTSTATUS (NTAPI *positioned_query_object_fn)(
    HANDLE, OBJECT_INFORMATION_CLASS, PVOID, ULONG, PULONG);

static positioned_query_object_fn positioned_query_object(void)
{
    static _Atomic(positioned_query_object_fn) cached;
    positioned_query_object_fn query = atomic_load_explicit(&cached, memory_order_relaxed);
    if (query) return query;
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    FARPROC symbol = ntdll ? GetProcAddress(ntdll, "NtQueryObject") : NULL;
    static_assert(sizeof(query) == sizeof(symbol),
                  "Windows function pointer representations must match");
    memcpy(&query, &symbol, sizeof(query));
    if (query) atomic_store_explicit(&cached, query, memory_order_relaxed);
    return query;
}

static HANDLE positioned_windows_handle(int fd, DWORD access)
{
#if defined(_MSC_VER) || defined(_UCRT)
    /* UCRT invokes the invalid-parameter handler for a closed descriptor. */
    _invalid_parameter_handler previous =
        _set_thread_local_invalid_parameter_handler(positioned_invalid_fd);
#endif
    intptr_t native = _get_osfhandle(fd);
#if defined(_MSC_VER) || defined(_UCRT)
    _set_thread_local_invalid_parameter_handler(previous);
#endif
    if (native == -1 || native == -2) {
        SetLastError(ERROR_INVALID_HANDLE);
        return INVALID_HANDLE_VALUE;
    }
    positioned_query_object_fn query = positioned_query_object();
    if (!query) {
        SetLastError(ERROR_PROC_NOT_FOUND);
        return INVALID_HANDLE_VALUE;
    }
    /* ReOpenFile can grant access that the original descriptor lacks. */
    PUBLIC_OBJECT_BASIC_INFORMATION info;
    if (query((HANDLE)native, ObjectBasicInformation, &info, sizeof(info), NULL) < 0) {
        SetLastError(ERROR_INVALID_HANDLE);
        return INVALID_HANDLE_VALUE;
    }
    if (!(info.GrantedAccess & access)) {
        SetLastError(ERROR_ACCESS_DENIED);
        return INVALID_HANDLE_VALUE;
    }
    return (HANDLE)native;
}

static HANDLE positioned_windows_reopen(HANDLE native, DWORD access)
{
    return ReOpenFile(native, access | SYNCHRONIZE,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        FILE_FLAG_OVERLAPPED);
}

static DWORD positioned_windows_complete(HANDLE file, OVERLAPPED *operation,
                                         BOOL ok, DWORD *transferred)
{
    DWORD error = ERROR_SUCCESS;
    if (ok) {
        *transferred = (DWORD)operation->InternalHigh;
    } else {
        error = GetLastError();
        /* Each reopened handle serves exactly one request, so a null hEvent
         * lets GetOverlappedResult wait on the file handle itself. */
        if (error == ERROR_IO_PENDING)
            error = GetOverlappedResult(file, operation, transferred, TRUE)
                ? ERROR_SUCCESS : GetLastError();
    }
    CloseHandle(file);
    if (error != ERROR_SUCCESS) SetLastError(error);
    return error;
}

int64_t platform_positioned_write(int fd, const void *data, size_t size,
                                  uint64_t offset)
{
    if (!positioned_windows_valid(fd, data, size, offset)) return -1;
    HANDLE native = positioned_windows_handle(fd, FILE_WRITE_DATA);
    if (native == INVALID_HANDLE_VALUE) return -1;
    if (!size) return 0;
    HANDLE positioned = positioned_windows_reopen(native, FILE_WRITE_DATA);
    if (positioned == INVALID_HANDLE_VALUE) return -1;
    OVERLAPPED operation = {0};
    operation.Offset = (DWORD)offset;
    operation.OffsetHigh = (DWORD)(offset >> 32);
    DWORD wrote = 0;
    BOOL ok = WriteFile(positioned, data, (DWORD)size, NULL, &operation);
    DWORD error = positioned_windows_complete(positioned, &operation, ok, &wrote);
    return error == ERROR_SUCCESS ? (int64_t)wrote : -1;
}

int64_t platform_positioned_read(int fd, void *data, size_t size,
                                 uint64_t offset)
{
    if (!positioned_windows_valid(fd, data, size, offset)) return -1;
    HANDLE native = positioned_windows_handle(fd, FILE_READ_DATA);
    if (native == INVALID_HANDLE_VALUE) return -1;
    if (!size) return 0;
    HANDLE positioned = positioned_windows_reopen(native, FILE_READ_DATA);
    if (positioned == INVALID_HANDLE_VALUE) return -1;
    OVERLAPPED operation = {0};
    operation.Offset = (DWORD)offset;
    operation.OffsetHigh = (DWORD)(offset >> 32);
    DWORD read = 0;
    BOOL ok = ReadFile(positioned, data, (DWORD)size, NULL, &operation);
    DWORD error = positioned_windows_complete(positioned, &operation, ok, &read);
    return error == ERROR_SUCCESS || error == ERROR_HANDLE_EOF ? (int64_t)read : -1;
}

#else
#include <errno.h>
#include <sys/types.h>
#include <unistd.h>

/* off_t may be narrower than the public 64-bit offset. */
#define POSITIONED_OFF_MAX _Generic((off_t)0, \
    signed char: SCHAR_MAX, short: SHRT_MAX, int: INT_MAX, \
    long: LONG_MAX, long long: LLONG_MAX)

int64_t platform_positioned_write(int fd, const void *data, size_t size,
                                  uint64_t offset)
{
    if (fd < 0 || (!data && size) ||
        !positioned_range_valid(offset, size, POSITIONED_OFF_MAX) ||
        size > (size_t)SSIZE_MAX) {
        errno = EINVAL;
        return -1;
    }
    ssize_t wrote;
    do {
        wrote = pwrite(fd, data, size, (off_t)offset);
    } while (wrote < 0 && errno == EINTR);
    return wrote < 0 ? -1 : (int64_t)wrote;
}

int64_t platform_positioned_read(int fd, void *data, size_t size,
                                 uint64_t offset)
{
    if (fd < 0 || (!data && size) ||
        !positioned_range_valid(offset, size, POSITIONED_OFF_MAX) ||
        size > (size_t)SSIZE_MAX) {
        errno = EINVAL;
        return -1;
    }
    ssize_t read_count;
    do {
        read_count = pread(fd, data, size, (off_t)offset);
    } while (read_count < 0 && errno == EINTR);
    return read_count < 0 ? -1 : (int64_t)read_count;
}
#endif
