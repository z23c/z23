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
#include <io.h>

static bool positioned_windows_valid(int fd, const void *data, size_t size,
                                     uint64_t offset)
{
    if (fd >= 0 && (data || !size) && size <= UINT32_MAX &&
        positioned_range_valid(offset, size, INT64_MAX)) return true;
    SetLastError(ERROR_INVALID_PARAMETER);
    return false;
}

int64_t platform_positioned_write(int fd, const void *data, size_t size,
                                  uint64_t offset)
{
    if (!positioned_windows_valid(fd, data, size, offset)) return -1;
    if (!size) return 0;
    intptr_t native = _get_osfhandle(fd);
    if (native == -1) return -1;
    HANDLE positioned = ReOpenFile((HANDLE)native, GENERIC_WRITE,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        FILE_FLAG_OVERLAPPED);
    if (positioned == INVALID_HANDLE_VALUE) return -1;
    OVERLAPPED operation = {0};
    operation.Offset = (DWORD)offset;
    operation.OffsetHigh = (DWORD)(offset >> 32);
    operation.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (!operation.hEvent) { CloseHandle(positioned); return -1; }
    DWORD wrote = 0;
    BOOL ok = WriteFile(positioned, data, (DWORD)size, &wrote, &operation);
    if (!ok && GetLastError() == ERROR_IO_PENDING)
        ok = GetOverlappedResult(positioned, &operation, &wrote, TRUE);
    CloseHandle(operation.hEvent);
    CloseHandle(positioned);
    return ok ? (int64_t)wrote : -1;
}

int64_t platform_positioned_read(int fd, void *data, size_t size,
                                 uint64_t offset)
{
    if (!positioned_windows_valid(fd, data, size, offset)) return -1;
    if (!size) return 0;
    intptr_t native = _get_osfhandle(fd);
    if (native == -1) return -1;
    HANDLE positioned = ReOpenFile((HANDLE)native, GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        FILE_FLAG_OVERLAPPED);
    if (positioned == INVALID_HANDLE_VALUE) return -1;
    OVERLAPPED operation = {0};
    operation.Offset = (DWORD)offset;
    operation.OffsetHigh = (DWORD)(offset >> 32);
    operation.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (!operation.hEvent) { CloseHandle(positioned); return -1; }
    DWORD read = 0;
    BOOL ok = ReadFile(positioned, data, (DWORD)size, &read, &operation);
    if (!ok && GetLastError() == ERROR_IO_PENDING)
        ok = GetOverlappedResult(positioned, &operation, &read, TRUE);
    CloseHandle(operation.hEvent);
    CloseHandle(positioned);
    return ok ? (int64_t)read : -1;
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
