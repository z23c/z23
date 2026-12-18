/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: exercise Windows positioned reads and writes, cursor independence,
 * concurrent I/O, EOF, and handle cleanup, and time random 4 KiB operations. */
#include "platform/positioned_io.h"

#include <windows.h>
#include <fcntl.h>
#include <inttypes.h>
#include <io.h>
#include <process.h>
#include <stdio.h>
#include <string.h>

enum {
    FILE_SIZE = 64,
    CURSOR = 7,
    THREADS = 4,
    THREAD_ROUNDS = 128,
    THREAD_BYTES = 8,
    BLOCK_SIZE = 4096,
    BLOCKS = 1024,
    BENCH_OPS = 10000,
};

static bool check(bool ok, const char *label)
{
    if (!ok)
        fprintf(stderr, "%s failed (Win32 error %lu)\n", label, GetLastError());
    return ok;
}

static bool check_count(int64_t actual, int64_t expected, const char *label)
{
    if (actual == expected) return true;
    fprintf(stderr, "%s: expected %" PRId64 ", got %" PRId64 " (Win32 error %lu)\n",
            label, expected, actual, GetLastError());
    return false;
}

static bool write_checks(int fd, uint8_t expected[FILE_SIZE])
{
    const uint8_t replacement[] = {0xb0, 0xb1, 0xb2, 0xb3};
    const int offset = 33;
    uint8_t actual[FILE_SIZE];
    bool ok = check_count(platform_positioned_write(fd, replacement,
                          sizeof(replacement), offset), sizeof(replacement),
                          "unaligned write");
    ok &= check_count(_telli64(fd), CURSOR, "cursor after positioned write");
    memcpy(expected + offset, replacement, sizeof(replacement));
    if (!check_count(_lseeki64(fd, 0, SEEK_SET), 0, "seek to verify write"))
        return false;
    if (check_count(_read(fd, actual, sizeof(actual)), sizeof(actual),
                    "read back entire file after write"))
        ok &= check(memcmp(actual, expected, sizeof(actual)) == 0,
                    "replacement and surrounding bytes");
    else
        ok = false;
    return check_count(_lseeki64(fd, CURSOR, SEEK_SET), CURSOR, "restore cursor")
           && ok;
}

static bool read_checks(int fd, const uint8_t expected[FILE_SIZE])
{
    uint8_t bytes[16] = {0};
    bool ok = check_count(platform_positioned_read(fd, bytes, sizeof(bytes), 29),
                          sizeof(bytes), "unaligned interior read");
    ok &= check(memcmp(bytes, expected + 29, sizeof(bytes)) == 0, "interior bytes");
    memset(bytes, 0xff, sizeof(bytes));
    ok &= check_count(platform_positioned_read(fd, bytes, sizeof(bytes),
                      FILE_SIZE - 5), 5, "partial read across EOF");
    ok &= check(memcmp(bytes, expected + FILE_SIZE - 5, 5) == 0 &&
                bytes[5] == 0xff, "partial read bytes and sentinel");
    ok &= check_count(platform_positioned_read(fd, bytes, sizeof(bytes),
                      FILE_SIZE), 0, "read at EOF");
    ok &= check_count(platform_positioned_read(fd, bytes, sizeof(bytes),
                      FILE_SIZE + 4096), 0, "read beyond EOF");
    ok &= check_count(_telli64(fd), CURSOR, "cursor after positioned reads");
    return ok;
}

static bool invalid_arguments(int fd)
{
    uint8_t byte = 0;
    const struct {
        int fd;
        uint8_t *buffer;
        size_t size;
        uint64_t offset;
        int64_t result;
    } cases[] = {
        {fd, NULL, 0, FILE_SIZE, 0},
        {-1, &byte, 1, 0, -1},
        {-1, NULL, 0, 0, -1},
        {fd, NULL, 1, 0, -1},
        {fd, &byte, 1, UINT64_MAX, -1},
        {fd, &byte, 2, INT64_MAX - 1, -1},
        {fd, &byte, SIZE_MAX, 0, -1},
    };
    bool ok = true;
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        int64_t read = platform_positioned_read(cases[i].fd, cases[i].buffer,
                                               cases[i].size, cases[i].offset);
        ok &= check_count(read, cases[i].result, "read argument validation");
        int64_t wrote = platform_positioned_write(cases[i].fd, cases[i].buffer,
                                                 cases[i].size, cases[i].offset);
        ok &= check_count(wrote, cases[i].result, "write argument validation");
    }
    ok &= check_count(_telli64(fd), CURSOR, "cursor after argument checks");
    return ok;
}

static bool access_check(const char *path, int flags)
{
    int fd = _open(path, flags | _O_BINARY);
    if (!check(fd >= 0, "open restricted descriptor")) return false;
    uint8_t byte = 1;
    bool ok = flags == _O_RDONLY
        ? check_count(platform_positioned_write(fd, &byte, 1, 0), -1,
                      "write on read-only descriptor")
        : check_count(platform_positioned_read(fd, &byte, 1, 0), -1,
                      "read on write-only descriptor");
    ok &= check_count(_close(fd), 0, "close restricted descriptor");
    return ok;
}

static bool closed_descriptor_check(const char *path)
{
    int fd = _open(path, _O_RDWR | _O_BINARY);
    if (!check(fd >= 0, "open descriptor to invalidate")) return false;
    if (!check_count(_close(fd), 0, "invalidate descriptor")) return false;
    uint8_t byte = 0;
    bool ok = check_count(platform_positioned_read(fd, &byte, 1, 0), -1,
                          "read with closed descriptor");
    ok &= check_count(platform_positioned_write(fd, &byte, 1, 0), -1,
                      "write with closed descriptor");
    ok &= check_count(platform_positioned_read(fd, NULL, 0, 0), -1,
                      "zero-length read with closed descriptor");
    ok &= check_count(platform_positioned_write(fd, NULL, 0, 0), -1,
                      "zero-length write with closed descriptor");
    return ok;
}

struct thread_io {
    int fd;
    unsigned index;
    volatile LONG *start;
    const uint8_t *expected;
};

static unsigned __stdcall thread_io_run(void *arg)
{
    const struct thread_io *job = arg;
    uint64_t read_offset = 1 + job->index * 11;
    uint64_t write_offset = FILE_SIZE + 1 + job->index * THREAD_BYTES;
    uint8_t bytes[THREAD_BYTES], pattern[THREAD_BYTES];
    while (!InterlockedCompareExchange(job->start, 0, 0)) Sleep(0);
    for (unsigned i = 0; i < THREAD_ROUNDS; ++i) {
        if (!check_count(platform_positioned_read(job->fd, bytes, sizeof(bytes),
                         read_offset), sizeof(bytes), "concurrent fixture read") ||
            !check(memcmp(bytes, job->expected + read_offset, sizeof(bytes)) == 0,
                   "concurrent fixture bytes"))
            return 1;
        memset(pattern, (int)(i + job->index), sizeof(pattern));
        if (!check_count(platform_positioned_write(job->fd, pattern,
                         sizeof(pattern), write_offset), sizeof(pattern),
                         "concurrent write") ||
            !check_count(platform_positioned_read(job->fd, bytes, sizeof(bytes),
                         write_offset), sizeof(bytes), "concurrent readback") ||
            !check(memcmp(bytes, pattern, sizeof(bytes)) == 0, "concurrent readback bytes"))
            return 1;
    }
    return 0;
}

static bool concurrent_checks(int fd, const uint8_t expected[FILE_SIZE])
{
    struct thread_io jobs[THREADS];
    HANDLE threads[THREADS];
    volatile LONG start = 0;
    unsigned started = 0;
    for (; started < THREADS; ++started) {
        jobs[started] = (struct thread_io){fd, started, &start, expected};
        threads[started] = (HANDLE)_beginthreadex(NULL, 0, thread_io_run,
                                                  &jobs[started], 0, NULL);
        if (!threads[started]) break;
    }
    InterlockedExchange(&start, 1);
    bool ok = check(started == THREADS, "start all four I/O threads");
    for (unsigned i = 0; i < started; ++i) {
        DWORD result = 1;
        ok &= check(WaitForSingleObject(threads[i], INFINITE) == WAIT_OBJECT_0 &&
                    GetExitCodeThread(threads[i], &result) && result == 0,
                    "join successful I/O thread");
        ok &= check(CloseHandle(threads[i]) != 0, "close I/O thread handle");
    }
    ok &= check_count(_telli64(fd), CURSOR, "cursor after concurrent I/O");
    return ok;
}

static bool benchmark(int fd, bool write, LARGE_INTEGER frequency)
{
    uint8_t block[BLOCK_SIZE];
    memset(block, 0x5a, sizeof(block));
    uint32_t random = UINT32_C(0x12345678);
    const char *label = write ? "positioned write" : "positioned read";
    LARGE_INTEGER start, end;
    if (!check(QueryPerformanceCounter(&start) != 0, "start benchmark")) return false;
    for (unsigned i = 0; i < BENCH_OPS; ++i) {
        random = random * UINT32_C(1664525) + UINT32_C(1013904223);
        uint64_t offset = (uint64_t)(random >> 22) * BLOCK_SIZE;
        int64_t count = write ? platform_positioned_write(fd, block, sizeof(block), offset)
                              : platform_positioned_read(fd, block, sizeof(block), offset);
        if (count != sizeof(block)) return check_count(count, sizeof(block), label);
    }
    if (!check(QueryPerformanceCounter(&end) && end.QuadPart > start.QuadPart,
               "stop benchmark")) return false;
    double seconds = (double)(end.QuadPart - start.QuadPart) / (double)frequency.QuadPart;
    printf("%s: %d random %d-byte ops, %.2f ops/sec, %.3f us/op\n",
           label, BENCH_OPS, BLOCK_SIZE, BENCH_OPS / seconds,
           seconds * 1000000.0 / BENCH_OPS);
    return check_count(_telli64(fd), CURSOR, "cursor after benchmark");
}

static bool benchmark_checks(int fd)
{
    LARGE_INTEGER frequency;
    if (!check(QueryPerformanceFrequency(&frequency) != 0, "benchmark timer frequency"))
        return false;
    uint8_t block[BLOCK_SIZE] = {0};
    if (!check_count(_lseeki64(fd, 0, SEEK_SET), 0, "seek to seed benchmark"))
        return false;
    for (unsigned i = 0; i < BLOCKS; ++i)
        if (!check_count(_write(fd, block, sizeof(block)), sizeof(block),
                         "seed benchmark block")) return false;
    if (!check_count(_lseeki64(fd, CURSOR, SEEK_SET), CURSOR, "set benchmark cursor"))
        return false;
    bool ok = benchmark(fd, false, frequency);
    ok &= benchmark(fd, true, frequency);
    return ok;
}

static bool completion_mode_check(const char *path)
{
    HANDLE original = CreateFileA(path, GENERIC_READ | GENERIC_WRITE,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
        OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    if (!check(original != INVALID_HANDLE_VALUE, "open overlapped descriptor"))
        return false;
    bool ok = check(SetFileCompletionNotificationModes(
                        original, FILE_SKIP_SET_EVENT_ON_HANDLE) != 0,
                    "disable file-handle signaling on original handle");
    int fd = _open_osfhandle((intptr_t)original, _O_RDWR | _O_BINARY);
    if (!check(fd >= 0, "wrap overlapped descriptor")) {
        check(CloseHandle(original) != 0, "close unwrapped original handle");
        return false;
    }
    uint8_t byte = 0x5a, actual = 0;
    ok &= check_count(platform_positioned_write(fd, &byte, 1, 3), 1,
                      "positioned write with original signaling disabled");
    ok &= check_count(platform_positioned_read(fd, &actual, 1, 3), 1,
                      "positioned read with original signaling disabled");
    ok &= check(actual == byte, "bytes with original signaling disabled");
    ok &= check_count(_telli64(fd), 0, "cursor with original signaling disabled");
    ok &= check_count(_close(fd), 0, "close overlapped descriptor");
    return ok;
}

static bool run_checks(int fd, const char *path, bool run_benchmark)
{
    uint8_t expected[FILE_SIZE];
    for (unsigned i = 0; i < sizeof(expected); ++i) expected[i] = (uint8_t)(i + 1);
    if (!check_count(_write(fd, expected, sizeof(expected)), sizeof(expected),
                     "seed acceptance fixture") ||
        !check_count(_lseeki64(fd, CURSOR, SEEK_SET), CURSOR, "set fixture cursor"))
        return false;
    bool ok = write_checks(fd, expected);
    ok &= read_checks(fd, expected);
    ok &= invalid_arguments(fd);
    ok &= concurrent_checks(fd, expected);
    if (run_benchmark) ok &= benchmark_checks(fd);
    ok &= completion_mode_check(path);
    ok &= access_check(path, _O_RDONLY);
    ok &= access_check(path, _O_WRONLY);
    ok &= closed_descriptor_check(path);
    return ok;
}

static bool exercise_temp_file(bool run_benchmark)
{
    char directory[MAX_PATH], path[MAX_PATH];
    DWORD size = GetTempPathA(sizeof(directory), directory);
    if (!check(size > 0 && size < sizeof(directory), "GetTempPathA") ||
        !check(GetTempFileNameA(directory, "zpi", 0, path) != 0, "GetTempFileNameA"))
        return false;
    int fd = _open(path, _O_RDWR | _O_BINARY);
    bool ok = check(fd >= 0, "open temporary fixture");
    if (ok) {
        ok = run_checks(fd, path, run_benchmark);
        ok &= check_count(_close(fd), 0, "close temporary fixture");
    }
    bool deleted = check(DeleteFileA(path) != 0, "DeleteFileA temporary fixture");
    if (run_benchmark) printf("temp cleanup: %s\n", deleted ? "OK" : "FAIL");
    return ok && deleted;
}

int main(void)
{
    /* Warm up MSVCRT's one-time lazy handles (threads and invalid-fd path)
     * before measuring handle-count invariance across the full suite. */
    if (!exercise_temp_file(false)) return 1;
    HANDLE process = GetCurrentProcess();
    DWORD before, after;
    if (!check(GetProcessHandleCount(process, &before) != 0, "initial handle count"))
        return 1;
    bool ok = exercise_temp_file(true);
    if (!check(GetProcessHandleCount(process, &after) != 0, "final handle count"))
        return 1;
    printf("handle delta = %" PRId64 " (%lu -> %lu)\n",
           (int64_t)after - before, before, after);
    ok &= check(after == before, "handle count unchanged");
    printf("positioned_io_acceptance: %s\n", ok ? "PASS" : "FAIL");
    return ok ? 0 : 1;
}
