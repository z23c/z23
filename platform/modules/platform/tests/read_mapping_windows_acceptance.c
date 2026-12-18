/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Native acceptance for the descriptor-backed read mapping seam. */
#include "platform/read_mapping.h"

#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#if defined(_WIN32)
#include <io.h>
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <psapi.h>
#else
#include <unistd.h>
#endif

static bool create_temp_path(char *path)
{
#if defined(_WIN32)
    char temp[MAX_PATH];
    if (!GetTempPathA(MAX_PATH, temp) ||
        !GetTempFileNameA(temp, "z23", 0, path)) return false;
    return true;
#else
    memcpy(path, "/tmp/z23-read-mapping-XXXXXX",
           sizeof("/tmp/z23-read-mapping-XXXXXX"));
    return true;
#endif
}

static int open_temp_file(char *path)
{
#if defined(_WIN32)
    return _open(path, _O_BINARY | _O_RDWR | _O_TRUNC,
                 _S_IREAD | _S_IWRITE);
#else
    return mkstemp(path);
#endif
}

static void fill_expected_bytes(uint8_t *expected, size_t size)
{
    for (size_t i = 0; i < size; ++i) expected[i] = (uint8_t)i;
}

static bool write_expected_and_sync(int fd, const uint8_t *expected,
                                    size_t size)
{
#if defined(_WIN32)
    if (_write(fd, expected, (unsigned)size) != (int)size ||
        _commit(fd) != 0) return false;
#else
    if (write(fd, expected, size) != (ssize_t)size ||
        fsync(fd) != 0) return false;
#endif
    return true;
}

static bool mapping_matches_expected(
    const struct platform_read_mapping *mapping, const uint8_t *expected,
    size_t size)
{
    if (mapping->size != size ||
        memcmp(mapping->data, expected, size) != 0) return false;
    return true;
}

static bool mapping_is_cleared(const struct platform_read_mapping *mapping)
{
    if (mapping->data || mapping->size ||
        mapping->native_mapping) return false;
    return true;
}

static bool close_and_delete_temp_file(int fd, const char *path)
{
#if defined(_WIN32)
    bool closed = fd < 0 || _close(fd) == 0;
    return DeleteFileA(path) && closed;
#else
    if (fd < 0) return true;
    bool closed = close(fd) == 0;
    return unlink(path) == 0 && closed;
#endif
}

#if defined(_WIN32)
enum { MIB = 1024 * 1024, MAPPING_SIZE = 32 * MIB, RELEASE_STEP = 12 * MIB };

static bool verify_release_failure(const SYSTEM_INFO *info)
{
    size_t page = info->dwPageSize;
    uintptr_t last = (uintptr_t)info->lpMaximumApplicationAddress;
    /* Unmapped pages inside the application range can report ERROR_NOT_LOCKED. */
    void *unmapped = (void *)(last - last % page + page);
    const struct platform_read_mapping bad = {.data = unmapped, .size = page};
    SetLastError(ERROR_SUCCESS);
    BOOL unlocked = VirtualUnlock(unmapped, page);
    DWORD error = unlocked ? ERROR_SUCCESS : GetLastError();
    size_t first = platform_read_mapping_release_below(&bad, 0, page);
    size_t second = platform_read_mapping_release_below(&bad, 0, page);
    if (error == ERROR_SUCCESS || error == ERROR_NOT_LOCKED ||
        first != 0 || second != 0) return false;
    printf("release: VirtualUnlock error=%lu, both calls kept offset zero\n",
           (unsigned long)error);
    return true;
}

static uint8_t fixture_byte(size_t offset)
{
    return (uint8_t)(offset * 131u + (offset >> 12) * 7u +
                     (offset >> 20) * 17u);
}

static bool write_large_fixture(int fd)
{
    if (_lseeki64(fd, 0, SEEK_SET) != 0) return false;
    uint8_t block[64 * 1024];
    for (size_t offset = 0; offset < MAPPING_SIZE; offset += sizeof(block)) {
        for (size_t i = 0; i < sizeof(block); ++i)
            block[i] = fixture_byte(offset + i);
        if (_write(fd, block, sizeof(block)) != (int)sizeof(block)) return false;
    }
    return _commit(fd) == 0;
}

static bool fixture_matches(const uint8_t *data, size_t start, size_t end)
{
    for (size_t offset = start; offset < end; ++offset) {
        if (data[offset] != fixture_byte(offset)) return false;
    }
    return true;
}

static void touch_pages(const volatile uint8_t *data, size_t size, size_t page)
{
    for (size_t offset = 0; offset < size; offset += page)
        (void)data[offset];
}

static bool working_set_size(size_t *size)
{
    PROCESS_MEMORY_COUNTERS counters = {0};
    if (!K32GetProcessMemoryInfo(GetCurrentProcess(), &counters, sizeof(counters)))
        return false;
    *size = counters.WorkingSetSize;
    return true;
}

static bool sample_residency(const uint8_t *data, size_t size, size_t page,
                             bool resident)
{
    if (size == 0) return true;
    size_t middle = (size / page / 2) * page;
    PSAPI_WORKING_SET_EX_INFORMATION entries[] = {
        {.VirtualAddress = (PVOID)(uintptr_t)data},
        {.VirtualAddress = (PVOID)(uintptr_t)(data + middle)},
        {.VirtualAddress = (PVOID)(uintptr_t)(data + size - page)},
    };
    if (!K32QueryWorkingSetEx(GetCurrentProcess(), entries, sizeof(entries)))
        return false;
    for (size_t i = 0; i < sizeof(entries) / sizeof(entries[0]); ++i) {
        if (entries[i].VirtualAttributes.Valid != resident) return false;
    }
    return true;
}

static bool release_step(const struct platform_read_mapping *mapping,
                         size_t *released, size_t page, size_t *working_set)
{
    size_t expected = *released + RELEASE_STEP;
    *released = platform_read_mapping_release_below(mapping, *released,
                                                    expected + page - 1);
    return *released == expected &&
           working_set_size(working_set) &&
           sample_residency(mapping->data, *released, page, false) &&
           sample_residency(mapping->data + *released, mapping->size - *released,
                            page, true);
}

static bool release_edges(const struct platform_read_mapping *mapping,
                          size_t released, size_t page)
{
    if (platform_read_mapping_release_below(mapping, released, released) != released ||
        platform_read_mapping_release_below(mapping, released, released - 1) != released ||
        platform_read_mapping_release_below(mapping, released + 1, released + page) !=
            released + 1 ||
        !sample_residency(mapping->data + released, mapping->size - released,
                          page, true))
        return false;
    if (!fixture_matches(mapping->data, 0, released) ||
        !sample_residency(mapping->data, released, page, true)) return false;
    return platform_read_mapping_release_below(mapping, released, SIZE_MAX) ==
               mapping->size &&
           sample_residency(mapping->data + released, mapping->size - released,
                            page, false) &&
           sample_residency(mapping->data, released, page, true);
}

static bool verify_release(const struct platform_read_mapping *mapping, size_t page)
{
    size_t before, touched, first, second, released = 0;
    if (!working_set_size(&before) ||
        !sample_residency(mapping->data, mapping->size, page, false)) return false;
    touch_pages(mapping->data, mapping->size, page);
    if (!working_set_size(&touched) ||
        !sample_residency(mapping->data, mapping->size, page, true)) return false;
    if (!release_step(mapping, &released, page, &first) ||
        !release_step(mapping, &released, page, &second)) return false;
    printf("release working set (bytes): untouched=%zu touched=%zu "
           "after_12_MiB=%zu after_24_MiB=%zu\n", before, touched, first, second);
    if (touched < before + 30 * MIB || touched < second + 16 * MIB)
        return false;
    if (!release_edges(mapping, released, page)) return false;
    puts("release: sampled residency, boundary checks, and 24 MiB exact readback PASS");
    return true;
}

static bool benchmark_reverse(const struct platform_read_mapping *mapping, size_t page)
{
    enum { CALLS = 10000, WINDOW = 64 * 1024 };
    LARGE_INTEGER frequency, begin, end;
    size_t start, stop;
    /* Populate both caches before starting the timer. */
    if (!platform_read_mapping_advise_reverse(mapping, mapping->size - 1, WINDOW,
                                              &start, &stop) ||
        !QueryPerformanceFrequency(&frequency) || !QueryPerformanceCounter(&begin))
        return false;
    size_t pages = mapping->size / page;
    for (size_t i = 0; i < CALLS; ++i) {
        size_t offset = mapping->size - 1 - (i % pages) * page;
        if (!platform_read_mapping_advise_reverse(mapping, offset, WINDOW,
                                                  &start, &stop))
            return false;
    }
    if (!QueryPerformanceCounter(&end)) return false;
    double ns = ((double)(end.QuadPart - begin.QuadPart) * 1e9) /
                ((double)frequency.QuadPart * CALLS);
    printf("reverse advise: %d calls, %.3f ns/call\n", CALLS, ns);
    return true;
}

static bool scan_mapping(const struct platform_read_mapping *mapping, bool trim)
{
    size_t peak = 0, remaining, released = 0;
    for (size_t start = 0; start < mapping->size; start += MIB) {
        size_t end = start + MIB;
        size_t current;
        if (!fixture_matches(mapping->data, start, end) || !working_set_size(&current))
            return false;
        if (current > peak) peak = current;
        if (trim) {
            released = platform_read_mapping_release_below(mapping, released, end);
            if (released != end) return false;
        }
    }
    if (!working_set_size(&remaining)) return false;
    if (remaining > peak) peak = remaining;
    printf("scan %s release: peak=%zu bytes (%.6f MiB), end=%zu bytes (%.6f MiB)\n",
           trim ? "with" : "without", peak, (double)peak / MIB, remaining,
           (double)remaining / MIB);
    return true;
}

static bool run_working_set_tests(int fd, struct platform_read_mapping *mapping)
{
    SYSTEM_INFO info;
    GetSystemInfo(&info);
    size_t page = info.dwPageSize;
    if (page == 0 || MIB % page != 0 || !verify_release_failure(&info) ||
        !write_large_fixture(fd) ||
        !platform_read_mapping_open(mapping, fd, MAPPING_SIZE))
        return false;
    if (!verify_release(mapping, page) || !benchmark_reverse(mapping, page))
        return false;
    /* Reopen the view for each scan so residency starts from the same state. */
    if (!platform_read_mapping_open(mapping, fd, MAPPING_SIZE) ||
        !scan_mapping(mapping, false)) return false;
    return platform_read_mapping_open(mapping, fd, MAPPING_SIZE) &&
           scan_mapping(mapping, true);
}
#endif

static int run_mapping_tests(int fd, struct platform_read_mapping *mapping)
{
    uint8_t expected[64];
    fill_expected_bytes(expected, sizeof(expected));
    if (!write_expected_and_sync(fd, expected, sizeof(expected))) return 3;
    if (!platform_read_mapping_open(mapping, fd, sizeof(expected))) return 4;
    if (!mapping_matches_expected(mapping, expected, sizeof(expected))) return 5;
    platform_read_mapping_advise_sequential(mapping);
    platform_read_mapping_close(mapping);
    platform_read_mapping_close(mapping);
    if (!mapping_is_cleared(mapping)) return 6;
    if (platform_read_mapping_open(mapping, fd, 0)) return 7;
#if defined(_WIN32)
    if (!run_working_set_tests(fd, mapping)) return 8;
#endif
    return 0;
}

int main(void)
{
#if defined(_WIN32)
    DWORD handles_before, handles_after;
    HANDLE process = GetCurrentProcess();
    if (!GetProcessHandleCount(process, &handles_before)) return 9;
#endif
    char path[
#if defined(_WIN32)
        MAX_PATH
#else
        64
#endif
    ];
    if (!create_temp_path(path)) return 1;
    int fd = open_temp_file(path);
    struct platform_read_mapping mapping;
    platform_read_mapping_init(&mapping);
    int result = fd < 0 ? 2 : run_mapping_tests(fd, &mapping);
    platform_read_mapping_close(&mapping);
    if (!close_and_delete_temp_file(fd, path)) result = 10;
#if defined(_WIN32)
    if (!GetProcessHandleCount(process, &handles_after)) return 9;
    printf("process handles: before=%lu after=%lu delta=%lld\n",
           (unsigned long)handles_before, (unsigned long)handles_after,
           (long long)handles_after - (long long)handles_before);
    if (handles_before != handles_after) return 9;
#endif
    if (result != 0) {
        fprintf(stderr, "read_mapping_acceptance: FAIL (step %d)\n", result);
        return result;
    }
    puts("read_mapping_acceptance: PASS");
    return 0;
}
