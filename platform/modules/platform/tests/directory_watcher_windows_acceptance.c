/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: Exercise recursive overlapped notifications and cancellation on NTFS. */
#include "platform/directory_compat.h"
#include "platform/directory_watcher.h"
#include "platform/windows_path.h"

#include <stdio.h>

enum fixture_path { TEMP, ROOT, OUTSIDE, MOVED, LIVE, DEEP, EXCLUDED, DELETABLE,
                    PRUNED, MOVING, SOURCE, RENAMED, IGNORED, EXCLUDED_FILE,
                    MOVING_SOURCE, MOVED_SOURCE, OVERFLOW_A, OVERFLOW_B, PATH_COUNT };
enum { QUIET_MS = 120, CHANGE_MS = 500, CHURN_CYCLES = 200 };

struct fixture {
    wchar_t path[PATH_COUNT][MAX_PATH];
    LARGE_INTEGER frequency;
};

static bool fail(const char *step)
{
    fprintf(stderr, "FAIL %s (win32=%lu)\n", step, (unsigned long)GetLastError());
    return false;
}

static LARGE_INTEGER counter(void)
{
    LARGE_INTEGER now;
    QueryPerformanceCounter(&now);
    return now;
}

static double elapsed_us(const struct fixture *f, LARGE_INTEGER start)
{
    return (counter().QuadPart - start.QuadPart) * 1000000.0 /
           f->frequency.QuadPart;
}

static bool ntfs_temp_directory(wchar_t temp[MAX_PATH])
{
    wchar_t volume[MAX_PATH], fs[16];
    DWORD len = GetTempPathW(MAX_PATH, temp);
    return len && len < MAX_PATH && GetVolumePathNameW(temp, volume, MAX_PATH) &&
           GetVolumeInformationW(volume, NULL, 0, NULL, NULL, NULL, fs, 16) &&
           wcscmp(fs, L"NTFS") == 0;
}

static bool fixture_paths(struct fixture *f)
{
    const wchar_t *suffixes[] = {
        [ROOT] = L"root", [OUTSIDE] = L"outside", [MOVED] = L"outside\\moving",
        [LIVE] = L"root\\live", [DEEP] = L"root\\live\\deep",
        [EXCLUDED] = L"root\\live\\excluded", [DELETABLE] = L"root\\live\\deletable",
        [PRUNED] = L"root\\live\\excluded.c", [MOVING] = L"root\\live\\moving",
        [SOURCE] = L"root\\live\\deep\\\u96ea\U0001f600.c",
        [RENAMED] = L"root\\live\\deep\\renamed.c",
        [IGNORED] = L"root\\live\\deep\\ignored.txt",
        [EXCLUDED_FILE] = L"root\\live\\excluded\\\u96ea\U0001f600.txt",
        [MOVING_SOURCE] = L"root\\live\\moving\\source.c",
        [MOVED_SOURCE] = L"outside\\moving\\source.c",
        [OVERFLOW_A] = L"root\\live\\deep\\a-long-name-for-buffer-overflow-acceptance.txt",
        [OVERFLOW_B] = L"root\\live\\deep\\b-long-name-for-buffer-overflow-acceptance.txt",
    };
    for (size_t i = ROOT; i < PATH_COUNT; ++i) {
        int n = swprintf(f->path[i], MAX_PATH, L"%ls\\%ls", f->path[TEMP], suffixes[i]);
        if (n < 0 || n >= MAX_PATH) {
            f->path[i][0] = L'\0';
            return fail("build fixture path");
        }
    }
    return true;
}

static bool setup(struct fixture *f)
{
    wchar_t temp[MAX_PATH];
    if (!ntfs_temp_directory(temp)) return fail("locate NTFS temp volume");
    if (!QueryPerformanceFrequency(&f->frequency) ||
        !GetTempFileNameW(temp, L"zdw", 0, f->path[TEMP]) ||
        !DeleteFileW(f->path[TEMP]) || !CreateDirectoryW(f->path[TEMP], NULL))
        return fail("create isolated fixture directory");
    return (fixture_paths(f) && CreateDirectoryW(f->path[ROOT], NULL) &&
            CreateDirectoryW(f->path[OUTSIDE], NULL) &&
            CreateDirectoryW(f->path[LIVE], NULL) &&
            CreateDirectoryW(f->path[DEEP], NULL) &&
            CreateDirectoryW(f->path[EXCLUDED], NULL) &&
            CreateDirectoryW(f->path[DELETABLE], NULL) &&
            CreateDirectoryW(f->path[PRUNED], NULL) &&
            CreateDirectoryW(f->path[MOVING], NULL)) || fail("create fixture tree");
}

static unsigned cleanup(const struct fixture *f)
{
    for (size_t i = SOURCE; i < PATH_COUNT; ++i)
        if (f->path[i][0]) DeleteFileW(f->path[i]);
    if (f->path[PRUNED][0]) DeleteFileW(f->path[PRUNED]);
    for (size_t i = MOVING; i > TEMP; --i)
        if (f->path[i][0]) RemoveDirectoryW(f->path[i]);
    if (!f->path[TEMP][0]) return 0;
    RemoveDirectoryW(f->path[TEMP]);
    return GetFileAttributesW(f->path[TEMP]) != INVALID_FILE_ATTRIBUTES ||
           GetLastError() != ERROR_FILE_NOT_FOUND;
}

static bool write_file(const wchar_t *path, DWORD disposition)
{
    HANDLE file = CreateFileW(path, FILE_APPEND_DATA, FILE_SHARE_READ, NULL,
                              disposition, FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE) return false;
    DWORD written = 0;
    bool ok = WriteFile(file, "x", 1, &written, NULL) && written == 1;
    return CloseHandle(file) && ok;
}

static bool expect_wait(struct platform_directory_watcher *watcher,
                        const struct fixture *f, const char *label,
                        LARGE_INTEGER start, DWORD timeout,
                        enum platform_directory_watch_result expected)
{
    enum platform_directory_watch_result result =
        platform_directory_watcher_wait(watcher, timeout, NULL, NULL);
    double us = elapsed_us(f, start);
    printf("%s: result=%d, %.1f us\n", label, result, us);
    double min_us = expected == PLATFORM_DIRECTORY_WATCH_TIMEOUT && timeout
        ? (timeout - 20) * 1000.0 : 0;
    double max_us = timeout == 0 ? 20000.0 :
        expected == PLATFORM_DIRECTORY_WATCH_TIMEOUT ? (timeout + 80) * 1000.0 :
        timeout * 1000.0;
    return (result == expected && us >= min_us && us <= max_us) || fail(label);
}

static bool recursive_changes(const struct fixture *f, const char *root)
{
    struct platform_directory_watcher watcher;
    platform_directory_watcher_init(&watcher);
    const char *labels[] = {"recursive create", "recursive modify",
                            "recursive rename", "recursive delete"};
    for (size_t i = 0; i < sizeof(labels) / sizeof(*labels); ++i) {
        if (!platform_directory_watcher_open(&watcher, root)) return fail("open watcher");
        LARGE_INTEGER start = counter();
        bool edited;
        switch (i) {
        case 0: edited = write_file(f->path[SOURCE], CREATE_NEW); break;
        case 1: edited = write_file(f->path[SOURCE], OPEN_EXISTING); break;
        case 2: edited = MoveFileW(f->path[SOURCE], f->path[RENAMED]); break;
        default: edited = DeleteFileW(f->path[RENAMED]); break;
        }
        bool ok = (edited || fail(labels[i])) &&
            expect_wait(&watcher, f, labels[i], start, CHANGE_MS,
                        PLATFORM_DIRECTORY_WATCH_CHANGED);
        platform_directory_watcher_close(&watcher);
        if (!ok) return false;
    }
    return true;
}

struct stop_probe { ULONGLONG start; unsigned samples; };

static bool stop_later(void *opaque)
{
    struct stop_probe *probe = opaque;
    probe->samples++;
    return GetTickCount64() - probe->start >= 65;
}

static bool timeout_and_stop(const struct fixture *f, const char *root)
{
    struct platform_directory_watcher watcher;
    platform_directory_watcher_init(&watcher);
    if (!platform_directory_watcher_open(&watcher, root)) return fail("open idle watcher");
    bool ok = expect_wait(&watcher, f, "zero timeout", counter(), 0,
                          PLATFORM_DIRECTORY_WATCH_TIMEOUT) &&
              expect_wait(&watcher, f, "bounded timeout", counter(), QUIET_MS,
                          PLATFORM_DIRECTORY_WATCH_TIMEOUT);
    struct stop_probe probe = {.start = GetTickCount64()};
    LARGE_INTEGER start = counter();
    enum platform_directory_watch_result result =
        platform_directory_watcher_wait(&watcher, 1000, stop_later, &probe);
    double us = elapsed_us(f, start);
    printf("stop: result=%d, %u samples, %.1f us\n", result, probe.samples, us);
    platform_directory_watcher_close(&watcher);
    return ok && ((result == PLATFORM_DIRECTORY_WATCH_STOPPED &&
                   probe.samples > 1 && us >= 50000.0 && us < 200000.0) ||
                  fail("stop while waiting"));
}

struct filter_probe {
    char expected[MAX_PATH * 4];
    unsigned excluded, ignored, included;
};

static bool descend(const char *name, void *opaque)
{
    struct filter_probe *probe = opaque;
    if (strcmp(name, "excluded") != 0 && strcmp(name, "excluded.c") != 0) return true;
    probe->excluded++;
    return false;
}

static bool include_file(const char *path, void *opaque)
{
    struct filter_probe *probe = opaque;
    if (strcmp(path, probe->expected) != 0) {
        probe->ignored++;
        return false;
    }
    probe->included++;
    return true;
}

static bool filtered_waits(struct platform_directory_watcher *watcher,
                           const struct fixture *f, struct filter_probe *probe)
{
    if (!write_file(f->path[EXCLUDED_FILE], CREATE_NEW) ||
        !expect_wait(watcher, f, "excluded subtree", counter(), QUIET_MS,
                     PLATFORM_DIRECTORY_WATCH_TIMEOUT) || !probe->excluded)
        return fail("prune excluded directory basename");
    if (!write_file(f->path[IGNORED], CREATE_NEW) ||
        !expect_wait(watcher, f, "excluded file", counter(), QUIET_MS,
                     PLATFORM_DIRECTORY_WATCH_TIMEOUT) || !probe->ignored)
        return fail("prune excluded file path");

    /* Queue excluded records before the included one while one read is armed. */
    LARGE_INTEGER start = counter();
    return (write_file(f->path[EXCLUDED_FILE], OPEN_EXISTING) &&
            write_file(f->path[IGNORED], OPEN_EXISTING) &&
            write_file(f->path[SOURCE], CREATE_NEW) &&
            expect_wait(watcher, f, "included UTF-8 file", start, CHANGE_MS,
                        PLATFORM_DIRECTORY_WATCH_CHANGED) && probe->included) ||
           fail("dispatch included absolute UTF-8 path");
}

static bool filtered_changes(const struct fixture *f, const char *root)
{
    struct filter_probe probe = {0};
    char relative[MAX_PATH * 4];
    if (!platform_windows_copy_utf8(f->path[SOURCE] + wcslen(f->path[ROOT]),
                                    relative, sizeof(relative)))
        return fail("encode expected filtered path");
    int n = snprintf(probe.expected, sizeof(probe.expected), "%s%s", root, relative);
    if (n < 0 || (size_t)n >= sizeof(probe.expected))
        return fail("build expected filtered path");
    for (char *p = probe.expected; *p; ++p)
        if (*p == '\\') *p = '/';

    struct platform_directory_watcher watcher;
    platform_directory_watcher_init(&watcher);
    if (!platform_directory_watcher_open_filtered(&watcher, root, descend,
                                                   include_file, &probe))
        return fail("open filtered watcher");
    bool ok = filtered_waits(&watcher, f, &probe);
    platform_directory_watcher_close(&watcher);
    return ok;
}

static bool include_c_file(const char *path, void *opaque)
{
    (void)opaque;
    const char *extension = strrchr(path, '.');
    return extension && strcmp(extension, ".c") == 0;
}

static bool filtered_file_deletion(const struct fixture *f, const char *root)
{
    struct filter_probe probe = {0};
    struct platform_directory_watcher watcher;
    platform_directory_watcher_init(&watcher);
    /* Reuse the excluded directory's path to exercise both leaf predicates. */
    if (!write_file(f->path[PRUNED], CREATE_NEW))
        return fail("create regular excluded.c before watching");
    if (!platform_directory_watcher_open_filtered(&watcher, root, descend,
                                                   include_c_file, &probe))
        return fail("open filtered file deletion watcher");
    bool ok = (DeleteFileW(f->path[PRUNED]) || fail("delete regular excluded.c")) &&
        expect_wait(&watcher, f, "included regular excluded.c deletion", counter(),
                    CHANGE_MS, PLATFORM_DIRECTORY_WATCH_CHANGED);
    platform_directory_watcher_close(&watcher);
    return ok;
}

static bool windows_root_supports_extended_notify(const char *root)
{
    typedef BOOL (WINAPI *read_extended_fn)(HANDLE, LPVOID, DWORD, BOOL, DWORD,
        LPDWORD, LPOVERLAPPED, LPOVERLAPPED_COMPLETION_ROUTINE, int);
    HMODULE module = GetModuleHandleW(L"kernel32.dll");
    FARPROC symbol = module ? GetProcAddress(module, "ReadDirectoryChangesExW") : NULL;
    if (!symbol) return false;
    read_extended_fn read_extended;
    static_assert(sizeof(read_extended) == sizeof(symbol));
    memcpy(&read_extended, &symbol, sizeof(read_extended));

    wchar_t wide[32768];
    if (!platform_windows_wide_path(root, wide)) return false;
    HANDLE dir = CreateFileW(wide, FILE_LIST_DIRECTORY,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED, NULL);
    if (dir == INVALID_HANDLE_VALUE) return false;

    OVERLAPPED ov = {.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL)};
    alignas(DWORD) unsigned char buf[1024];
    bool supported = false;
    if (ov.hEvent) {
        if (read_extended(dir, buf, sizeof(buf), TRUE,
                FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_DIR_NAME,
                NULL, &ov, NULL, 2 /* ReadDirectoryNotifyExtendedInformation */) ||
            GetLastError() == ERROR_IO_PENDING) {
            DWORD bytes;
            CancelIoEx(dir, &ov);
            DWORD error = GetOverlappedResult(dir, &ov, &bytes, TRUE)
                ? ERROR_SUCCESS : GetLastError();
            supported = error != ERROR_INVALID_FUNCTION && error != ERROR_NOT_SUPPORTED &&
                        error != ERROR_CALL_NOT_IMPLEMENTED && error != ERROR_INVALID_PARAMETER;
        }
        CloseHandle(ov.hEvent);
    }
    CloseHandle(dir);
    return supported;
}

static bool expect_excluded_directory_deletion(struct platform_directory_watcher *watcher,
                                               const struct fixture *f,
                                               const struct filter_probe *probe,
                                               bool extended)
{
    if (!extended) {
        /* Legacy records lack attributes, so the file predicate accepts this name. */
        return expect_wait(watcher, f, "excluded directory deletion", counter(),
                           CHANGE_MS, PLATFORM_DIRECTORY_WATCH_CHANGED);
    }
    return expect_wait(watcher, f, "excluded directory deletion", counter(),
                       QUIET_MS, PLATFORM_DIRECTORY_WATCH_TIMEOUT) && probe->excluded;
}

static bool filtered_removals(const struct fixture *f, const char *root)
{
    struct filter_probe probe = {0};
    struct platform_directory_watcher watcher;
    platform_directory_watcher_init(&watcher);
    if (!write_file(f->path[MOVING_SOURCE], CREATE_NEW))
        return fail("populate directory to move");
    bool extended = windows_root_supports_extended_notify(root);
    if (!platform_directory_watcher_open_filtered(&watcher, root, descend,
                                                   include_c_file, &probe))
        return fail("open filtered directory watcher");
    bool ok = (RemoveDirectoryW(f->path[DELETABLE]) || fail("remove included directory")) &&
        expect_wait(&watcher, f, "included directory deletion", counter(),
                    CHANGE_MS, PLATFORM_DIRECTORY_WATCH_CHANGED) &&
        (MoveFileW(f->path[MOVING], f->path[MOVED]) || fail("move included directory")) &&
        expect_wait(&watcher, f, "included directory moved out", counter(),
                    CHANGE_MS, PLATFORM_DIRECTORY_WATCH_CHANGED) &&
        (RemoveDirectoryW(f->path[PRUNED]) || fail("remove excluded directory")) &&
        expect_excluded_directory_deletion(&watcher, f, &probe, extended);
    platform_directory_watcher_close(&watcher);
    return ok && filtered_file_deletion(f, root);
}

static bool zero_timeout_drains(const struct fixture *f, const char *root)
{
    struct platform_directory_watcher watcher;
    platform_directory_watcher_init(&watcher);
    if (!platform_directory_watcher_open_filtered(&watcher, root, NULL,
                                                   include_c_file, NULL))
        return fail("open zero-timeout filtered watcher");
    /* The first write completes the armed read with filtered records. */
    bool ok = (write_file(f->path[IGNORED], OPEN_EXISTING) || fail("queue excluded write")) &&
        (write_file(f->path[SOURCE], OPEN_EXISTING) || fail("queue included write")) &&
        expect_wait(&watcher, f, "zero timeout drains filtered batch", counter(),
                    0, PLATFORM_DIRECTORY_WATCH_CHANGED);
    platform_directory_watcher_close(&watcher);
    return ok;
}

static bool overflow(const struct fixture *f, const char *root)
{
    struct platform_directory_watcher watcher;
    platform_directory_watcher_init(&watcher);
    const wchar_t *from = f->path[OVERFLOW_A], *to = f->path[OVERFLOW_B];
    if (!platform_directory_watcher_open(&watcher, root)) return fail("open overflow watcher");
    /* The first edit completes the pending read. The remaining rename
     * records exceed the 64 KiB kernel buffer before the next read. */
    bool ok = write_file(from, CREATE_NEW);
    for (unsigned i = 0; ok && i < 500; ++i) {
        ok = MoveFileW(from, to);
        const wchar_t *saved = from;
        from = to;
        to = saved;
    }
    ok = (ok || fail("fill notification buffer")) &&
        expect_wait(&watcher, f, "before overflow", counter(), CHANGE_MS,
                    PLATFORM_DIRECTORY_WATCH_CHANGED) &&
        expect_wait(&watcher, f, "overflow", counter(), CHANGE_MS,
                    PLATFORM_DIRECTORY_WATCH_OVERFLOW);
    platform_directory_watcher_close(&watcher);
    return ok;
}

static bool churn(const struct fixture *f, const char *root)
{
    struct platform_directory_watcher watcher;
    platform_directory_watcher_init(&watcher);
    LARGE_INTEGER start = counter();
    for (unsigned i = 0; i < CHURN_CYCLES; ++i) {
        if (!platform_directory_watcher_open(&watcher, root)) return fail("churn open");
        platform_directory_watcher_close(&watcher);
    }
    printf("pending open/close cycles: %u in %.1f ms\n", CHURN_CYCLES,
           elapsed_us(f, start) / 1000.0);
    return true;
}

int main(void)
{
    struct fixture f = {0};
    char root[MAX_PATH * 4], input[MAX_PATH * 4];
    DWORD before, after;
    if (!GetProcessHandleCount(GetCurrentProcess(), &before))
        return !fail("read initial handle count");
    bool ok = setup(&f) && platform_windows_copy_utf8(f.path[ROOT], input, sizeof(input)) &&
        platform_directory_canonical_real(input, root, sizeof(root)) &&
        recursive_changes(&f, root) && timeout_and_stop(&f, root) &&
        filtered_changes(&f, root) && filtered_removals(&f, root) &&
        zero_timeout_drains(&f, root) && overflow(&f, root) && churn(&f, root);
    unsigned leftovers = cleanup(&f);
    if (!GetProcessHandleCount(GetCurrentProcess(), &after))
        return !fail("read final handle count");
    long delta = (long)after - (long)before;
    printf("handle delta = %ld, temp leftovers = %u\n", delta, leftovers);
    return ok && delta == 0 && leftovers == 0 ? 0 : 1;
}
