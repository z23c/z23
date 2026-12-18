/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * purpose: read-only memory mapping of a file, portable across POSIX mmap
 * and Windows file mappings. */

/* madvise(MADV_DONTNEED) is a BSD/Linux extension outside strict POSIX. */
#if defined(__linux__) && !defined(_DEFAULT_SOURCE)
#define _DEFAULT_SOURCE 1
#endif

#include "platform/read_mapping.h"
#ifdef ZCL_TESTING
#include "platform/read_mapping_testing.h"
#endif
#include "platform/positioned_file.h"
#include "util/log_macros.h"

#include <limits.h>
#include <errno.h>
#include <stdatomic.h>
#include <string.h>

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <io.h>

#else
#include <sys/mman.h>
#include <unistd.h>
#endif

#ifdef ZCL_TESTING
static _Thread_local void (*read_mapping_observer)(
    int, const struct platform_read_mapping *, void *);
static _Thread_local void *read_mapping_observer_context;

void platform_read_mapping_observe_for_testing(
    void (*observer)(int fd, const struct platform_read_mapping *mapping,
                     void *context),
    void *context)
{
    read_mapping_observer = observer;
    read_mapping_observer_context = context;
}
#endif

static bool read_mapping_invalid(void)
{
#if defined(_WIN32)
    SetLastError(ERROR_INVALID_PARAMETER);
#else
    errno = EINVAL;
#endif
    return false;
}

static bool read_mapping_size_valid(size_t size)
{
    uint64_t limit = INT64_MAX;
#if !defined(_WIN32)
    limit = _Generic((off_t)0, signed char: SCHAR_MAX, short: SHRT_MAX,
                     int: INT_MAX, long: LONG_MAX, long long: LLONG_MAX);
#endif
    return size != 0 && size <= limit && size <= PTRDIFF_MAX;
}

void platform_read_mapping_init(struct platform_read_mapping *mapping)
{
    if (!mapping) return;
    mapping->data = NULL;
    mapping->size = 0;
    mapping->native_mapping = NULL;
}

bool platform_read_mapping_open(struct platform_read_mapping *mapping,
                                int fd, size_t size)
{
    platform_read_mapping_close(mapping);
    if (!mapping || fd < 0 || !read_mapping_size_valid(size))
        return read_mapping_invalid();

#if defined(_WIN32)
    intptr_t raw_handle = _get_osfhandle(fd);
    if (raw_handle == -1) return false;
    HANDLE section = CreateFileMappingW((HANDLE)raw_handle, NULL,
                                        PAGE_READONLY, 0, 0, NULL);
    if (!section) return false;
    const uint8_t *view = (const uint8_t *)MapViewOfFile(
        section, FILE_MAP_READ, 0, 0, size);
    if (!view) {
        CloseHandle(section);
        return false;
    }
    mapping->native_mapping = section;
    mapping->data = view;
#else
    void *view = mmap(NULL, size, PROT_READ, MAP_PRIVATE, fd, 0);
    if (view == MAP_FAILED) return false;
    mapping->data = (const uint8_t *)view;
#endif
    mapping->size = size;
#ifdef ZCL_TESTING
    if (read_mapping_observer)
        read_mapping_observer(fd, mapping, read_mapping_observer_context);
#endif
    return true;
}

bool platform_read_mapping_open_positioned(
    struct platform_read_mapping *mapping,
    const struct platform_positioned_file *file, size_t size)
{
    platform_read_mapping_close(mapping);
    if (!mapping || !file || !read_mapping_size_valid(size))
        return read_mapping_invalid();
#if defined(_WIN32)
    if (!file->native || file->native == (uintptr_t)INVALID_HANDLE_VALUE)
        return read_mapping_invalid();
    HANDLE section = CreateFileMappingW((HANDLE)file->native, NULL,
                                        PAGE_READONLY, 0, 0, NULL);
    if (!section) return false;
    const uint8_t *view = MapViewOfFile(section, FILE_MAP_READ, 0, 0, size);
    if (!view) {
        CloseHandle(section);
        return false;
    }
    mapping->native_mapping = section;
    mapping->data = view;
    mapping->size = size;
    return true;
#else
    if (file->native > INT_MAX) return read_mapping_invalid();
    return platform_read_mapping_open(mapping, (int)file->native, size);
#endif
}

#if defined(_WIN32)
static _Atomic size_t g_win_page_size;

static size_t read_mapping_win_page_size(void)
{
    size_t page = atomic_load_explicit(&g_win_page_size, memory_order_relaxed);
    if (page == 0) {
        /* Concurrent first callers can publish the same system page size. */
        SYSTEM_INFO info;
        GetSystemInfo(&info);
        page = info.dwPageSize;
        atomic_store_explicit(&g_win_page_size, page, memory_order_relaxed);
    }
    return page;
}

struct platform_win_memory_range_entry {
    PVOID virtual_address;
    SIZE_T number_of_bytes;
};

typedef BOOL (WINAPI *prefetch_fn)(HANDLE, ULONG_PTR,
                                  const struct platform_win_memory_range_entry *, ULONG);

enum { PREFETCH_UNPROBED, PREFETCH_PROBING, PREFETCH_PROBED };
static _Atomic int g_win_prefetch_state;
static prefetch_fn g_win_prefetch;

static prefetch_fn read_mapping_win_prefetch(void)
{
    int state = atomic_load_explicit(&g_win_prefetch_state, memory_order_acquire);
    if (state == PREFETCH_PROBED) return g_win_prefetch;
    if (state == PREFETCH_UNPROBED && atomic_compare_exchange_strong_explicit(
            &g_win_prefetch_state, &state, PREFETCH_PROBING,
            memory_order_acquire, memory_order_acquire)) {
        HMODULE kernel = GetModuleHandleW(L"kernel32.dll");
        FARPROC symbol = kernel ? GetProcAddress(kernel, "PrefetchVirtualMemory") : NULL;
        static_assert(sizeof(g_win_prefetch) == sizeof(symbol),
                      "Windows function pointer representations must match");
        memcpy(&g_win_prefetch, &symbol, sizeof(g_win_prefetch));
        atomic_store_explicit(&g_win_prefetch_state, PREFETCH_PROBED,
                              memory_order_release);
        return g_win_prefetch;
    }
    /* Advice can be skipped while another caller resolves the symbol. */
    return state == PREFETCH_PROBED ? g_win_prefetch : NULL;
}

static void read_mapping_prefetch(const uint8_t *data, size_t size)
{
    prefetch_fn prefetch = read_mapping_win_prefetch();
    if (prefetch) {
        struct platform_win_memory_range_entry range = {(PVOID)data, size};
        (void)prefetch(GetCurrentProcess(), 1, &range, 0);
    }
}

static bool read_mapping_win_unlock(const uint8_t *data, size_t size)
{
    if (VirtualUnlock((LPVOID)(uintptr_t)data, size)) return true;
    DWORD err = GetLastError();
    /* VirtualUnlock evicts unlocked pages and reports ERROR_NOT_LOCKED. */
    if (err == ERROR_NOT_LOCKED) return true;

    /* The standalone Windows target links only this file and its test. */
    static _Atomic bool g_win_release_warned;
    if (!atomic_exchange_explicit(&g_win_release_warned, true,
                                  memory_order_relaxed))
        ZCL_LOG_RAW("WARN [read_mapping] VirtualUnlock failed error=%lu\n",
                    (unsigned long)err);
    return false;
}
#endif

void platform_read_mapping_advise_sequential(
    const struct platform_read_mapping *mapping)
{
    if (!mapping || !mapping->data || mapping->size == 0) return;
#if defined(_WIN32)
    read_mapping_prefetch(mapping->data, mapping->size);
#else
    (void)posix_madvise((void *)mapping->data, mapping->size,
                        POSIX_MADV_SEQUENTIAL);
    (void)posix_madvise((void *)mapping->data, mapping->size,
                        POSIX_MADV_WILLNEED);
#endif
}

bool platform_read_mapping_advise_reverse(
    const struct platform_read_mapping *mapping, size_t offset, size_t window,
    size_t *start, size_t *end)
{
    if (!mapping || !mapping->data || offset >= mapping->size || !window ||
        !start || !end) return read_mapping_invalid();
#if defined(_WIN32)
    size_t page = read_mapping_win_page_size();
#else
    long page_value = sysconf(_SC_PAGESIZE);
    if (page_value <= 0) return false;
    size_t page = (size_t)page_value;
#endif
    if (!page) return false;
    size_t current = offset - offset % page;
    size_t low = offset > window ? offset - window : 0;
    low -= low % page;
    size_t high = mapping->size - current < page ? mapping->size : current + page;
    *start = low;
    *end = high;
#if defined(_WIN32)
    read_mapping_prefetch(mapping->data + low, high - low);
#else
    (void)posix_madvise((void *)(mapping->data + low), high - low, POSIX_MADV_WILLNEED);
#endif
    return true;
}

size_t platform_read_mapping_release_below(
    const struct platform_read_mapping *mapping, size_t released,
    size_t consumed)
{
#if defined(__linux__)
    if (!mapping || !mapping->data) return released;
    long page = sysconf(_SC_PAGESIZE);
    if (page <= 0) return released;
    if (consumed > mapping->size) consumed = mapping->size;
    size_t end = consumed - consumed % (size_t)page;
    if (end <= released) return released;
    /* MADV_DONTNEED on a read-only private file mapping only drops the
     * pages; posix_madvise(POSIX_MADV_DONTNEED) is a no-op in glibc. */
    int rc = madvise((void *)(mapping->data + released), end - released,
                     MADV_DONTNEED);
    if (rc != 0) {
        int err = errno;
        /* The release is advisory: the pages stay resident and the
         * failure is logged once per process. */
        static _Atomic bool g_release_warned;
        if (!atomic_exchange_explicit(&g_release_warned, true,
                                      memory_order_relaxed))
            LOG_WARN("read_mapping",
                     "madvise(MADV_DONTNEED) failed errno=%d (%s); "
                     "consumed pages stay resident",
                     err, strerror(err));
        return released;
    }
    return end;
#elif defined(_WIN32)
    if (!mapping || !mapping->data) return released;
    size_t page = read_mapping_win_page_size();
    if (!page) return released;
    if (released % page != 0) return released;
    if (consumed > mapping->size) consumed = mapping->size;
    size_t end = consumed - consumed % page;
    if (end <= released) return released;
    return read_mapping_win_unlock(mapping->data + released, end - released)
        ? end : released;
#else
    (void)mapping; (void)consumed;
    return released;
#endif
}

void platform_read_mapping_close(struct platform_read_mapping *mapping)
{
    if (!mapping) return;
    if (mapping->data) {
#if defined(_WIN32)
        (void)UnmapViewOfFile(mapping->data);
#else
        (void)munmap((void *)mapping->data, mapping->size);
#endif
    }
#if defined(_WIN32)
    if (mapping->native_mapping)
        (void)CloseHandle((HANDLE)mapping->native_mapping);
#endif
    platform_read_mapping_init(mapping);
}
