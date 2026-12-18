/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: exercise native heap reclamation, storage probing and descriptor
 * cloning, and measure reclamation, probe latency and resource cleanup. */
#include "base/safe_alloc.h"
#include "platform/allocator_compat.h"
#include "platform/file_clone.h"
#include "util/hw_profile.h"

#include <fcntl.h>
#include <io.h>
#include <limits.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <wchar.h>
#include <windows.h>
#include <psapi.h>
#include <winioctl.h>

enum { PAGE_KIB = 4, BLOCK_COUNT = 16384, ALLOC_KIB = 64 * 1024 };
static const char payload[] = "unaligned clone fixture";

static bool check(bool ok, const char *message)
{
    if (!ok)
        fprintf(stderr, "FAIL: %s (win32=%lu)\n", message,
                (unsigned long)GetLastError());
    return ok;
}

static bool memory_sample(PROCESS_MEMORY_COUNTERS_EX *sample)
{
    return GetProcessMemoryInfo(GetCurrentProcess(), (PROCESS_MEMORY_COUNTERS *)sample,
                                sizeof(*sample)) != FALSE;
}

static bool benchmark_allocator(bool report)
{
    PROCESS_MEMORY_COUNTERS_EX peak = {0}, before = {0}, after = {0};
    void *blocks[BLOCK_COUNT];
    size_t count = 0, remaining = ALLOC_KIB;
    while (remaining != 0) {
        size_t kib = PAGE_KIB * (1 + count % 16);
        if (kib > remaining) kib = remaining;
        volatile unsigned char *block = zcl_malloc(kib * 1024, "heap benchmark");
        if (!block) break;
        blocks[count++] = (void *)block;
        for (size_t page = 0; page < kib; page += PAGE_KIB)
            block[page * 1024] = 1;
        remaining -= kib;
    }
    bool ok = memory_sample(&peak);
    while (count != 0) free(blocks[--count]);
    ok = memory_sample(&before) && ok;
    platform_allocator_release_free_pages();
    ok = memory_sample(&after) && ok;
    if (!check(remaining == 0 && ok, "allocate, touch and sample 64 MiB"))
        return false;
    if (report)
        printf("heap private_peak=%llu private_before=%llu private_after=%llu "
               "working_set_peak=%llu working_set_before=%llu working_set_after=%llu\n",
               (unsigned long long)peak.PrivateUsage,
               (unsigned long long)before.PrivateUsage,
               (unsigned long long)after.PrivateUsage,
               (unsigned long long)peak.WorkingSetSize,
               (unsigned long long)before.WorkingSetSize,
               (unsigned long long)after.WorkingSetSize);
    return true;
}

static bool check_storage_paths(void)
{
    const struct {
        const char *input;
        const wchar_t *expected;
    } paths[] = {
        {"C:\\", L"C:\\"},
        {"c:/sub/dir", L"c:\\sub\\dir"},
        {"C:\\mount\\data", L"C:\\mount\\data"},
        {"\\\\?\\C:\\mount\\data", L"\\\\?\\C:\\mount\\data"},
        {"\\\\?\\Volume{01234567-89ab-cdef-0123-456789abcdef}\\",
         L"\\\\?\\Volume{01234567-89ab-cdef-0123-456789abcdef}\\"},
        {"\\\\server\\share\\dir", NULL},
        {"\\\\?\\UNC\\server\\share\\dir", NULL},
        {"\\\\.\\C:\\", NULL},
        {"\\\\?\\Volume{01234567-89ab-cdef-0123-456789abcdeg}\\", NULL},
        {"C:\\bad*name", NULL},
        {"", NULL},
        {"\xff", NULL},
        {NULL, NULL},
    };
    wchar_t normalized[32768];
    for (size_t i = 0; i < sizeof(paths) / sizeof(*paths); i++) {
        bool ok = hw_profile_windows_path_for_testing(paths[i].input, normalized, 32768);
        if (ok != (paths[i].expected != NULL) ||
            (ok && wcscmp(normalized, paths[i].expected) != 0)) {
            fprintf(stderr, "FAIL: storage path case %zu\n", i);
            return false;
        }
    }
    char long_path[32769] = "\\\\?\\C:\\";
    memset(long_path + 7, 'a', sizeof(long_path) - 8);
    long_path[sizeof(long_path) - 1] = '\0';
    if (!check(!hw_profile_windows_path_for_testing(long_path, normalized, 32768),
               "over-limit storage path")) return false;
    const size_t length = MAX_PATH + 24;
    long_path[length] = '\0';
    long_path[150] = '\\';
    if (!check(hw_profile_windows_path_for_testing(long_path, normalized, 32768) &&
               wcslen(normalized) == length, "extended-length storage path"))
        return false;
    for (size_t i = 0; i < length; i++)
        if (!check(normalized[i] == (wchar_t)long_path[i], "extended path spelling"))
            return false;
    return check(!hw_profile_windows_path_for_testing("C:\\mount\\data", normalized, 4),
                 "undersized normalization buffer");
}

static bool check_storage_responses(void)
{
    const STORAGE_DEVICE_DESCRIPTOR device = {
        .Version = sizeof(device), .Size = sizeof(device), .BusType = BusTypeSata,
    };
    const DEVICE_SEEK_PENALTY_DESCRIPTOR seek = {
        .Version = sizeof(seek), .Size = sizeof(seek), .IncursSeekPenalty = 0,
    };
    const struct {
        STORAGE_BUS_TYPE bus;
        BYTE penalty;
        bool known;
        bool rotational;
    } media[] = {
        {BusTypeNvme, 0, true, false}, {BusTypeSata, 0, true, false},
        {BusTypeSas, 0, true, false}, {BusTypeAta, 0, true, false},
        {BusTypeSata, 1, true, true},
        {BusTypeUsb, 1, false, false}, {BusTypeRAID, 1, false, false},
        {BusTypeVirtual, 1, false, false}, {BusTypeSpaces, 1, false, false},
        {BusTypeiScsi, 1, false, false}, {BusTypeUnknown, 1, false, false},
        {BusTypeScsi, 0, false, false}, {BusTypeFileBackedVirtual, 0, false, false},
    };
    for (size_t i = 0; i < sizeof(media) / sizeof(*media); i++) {
        STORAGE_DEVICE_DESCRIPTOR desc = device;
        DEVICE_SEEK_PENALTY_DESCRIPTOR penalty = seek;
        desc.BusType = media[i].bus;
        penalty.IncursSeekPenalty = media[i].penalty;
        bool rotational = true;
        bool known = hw_profile_windows_storage_for_testing(&desc, sizeof(desc), &penalty,
                                                            sizeof(penalty), &rotational);
        if (!check(known == media[i].known && rotational == media[i].rotational,
                   "typed storage media observation")) return false;
    }

    STORAGE_DEVICE_DESCRIPTOR desc = device;
    DEVICE_SEEK_PENALTY_DESCRIPTOR penalty = seek;
    DWORD device_bytes = sizeof(desc), seek_bytes = sizeof(penalty);
    const struct { DWORD *field, value; } invalid[] = {
        {&device_bytes, sizeof(desc) - 1}, {&desc.Version, sizeof(desc) + 1},
        {&desc.Size, sizeof(desc) - 1}, {&desc.Size, sizeof(desc) + 1},
        {&seek_bytes, sizeof(penalty) - 1}, {&penalty.Version, sizeof(penalty) + 1},
        {&penalty.Size, sizeof(penalty) - 1}, {&penalty.Size, sizeof(penalty) + 1},
    };
    for (size_t i = 0; i < sizeof(invalid) / sizeof(*invalid); i++) {
        DWORD original = *invalid[i].field;
        *invalid[i].field = invalid[i].value;
        bool rotational = true;
        bool known = hw_profile_windows_storage_for_testing(&desc, device_bytes, &penalty,
                                                            seek_bytes, &rotational);
        *invalid[i].field = original;
        if (!check(!known && !rotational, "malformed storage observation is unknown"))
            return false;
    }
    penalty.IncursSeekPenalty = 2;
    bool rotational = true;
    bool known = hw_profile_windows_storage_for_testing(&desc, device_bytes, &penalty,
                                                        seek_bytes, &rotational);
    return check(!known && !rotational, "invalid seek-penalty bit is unknown");
}

static bool profile_storage(const char *path, bool *known)
{
    hw_profile_reset_for_testing();
    hw_profile_init(path);
    return hw_profile_datadir_rotational(known);
}

static int query_system_drive_bus(HANDLE drive)
{
    STORAGE_PROPERTY_QUERY query = {
        .PropertyId = StorageDeviceProperty, .QueryType = PropertyStandardQuery,
    };
    union {
        STORAGE_DEVICE_DESCRIPTOR device;
        char bytes[4096];
    } response = {0};
    DWORD bytes = 0;
    if (!DeviceIoControl(drive, IOCTL_STORAGE_QUERY_PROPERTY, &query, sizeof(query),
                         &response, sizeof(response), &bytes, NULL))
        return -1;
    if (bytes < sizeof(response.device) || response.device.Version != sizeof(response.device))
        return -1;
    if (response.device.Size < sizeof(response.device) || response.device.Size > bytes)
        return -1;
    return response.device.BusType;
}

static int query_system_drive_penalty(HANDLE drive)
{
    STORAGE_PROPERTY_QUERY query = {
        .PropertyId = StorageDeviceSeekPenaltyProperty,
        .QueryType = PropertyStandardQuery,
    };
    DEVICE_SEEK_PENALTY_DESCRIPTOR seek = {0};
    DWORD bytes = 0;
    if (!DeviceIoControl(drive, IOCTL_STORAGE_QUERY_PROPERTY, &query, sizeof(query),
                         &seek, sizeof(seek), &bytes, NULL))
        return -1;
    if (bytes != sizeof(seek) || seek.Version != bytes || seek.Size != bytes)
        return -1;
    return seek.IncursSeekPenalty <= 1 ? (int)seek.IncursSeekPenalty : -1;
}

static bool system_drive_storage(int *bus, int *penalty)
{
    *bus = *penalty = -1;
    if (GetDriveTypeW(L"C:\\") != DRIVE_FIXED) return false;
    HANDLE drive = CreateFileW(L"\\\\.\\C:", 0, FILE_SHARE_READ | FILE_SHARE_WRITE,
                               NULL, OPEN_EXISTING, 0, NULL);
    if (drive == INVALID_HANDLE_VALUE) return false;
    *bus = query_system_drive_bus(drive);
    *penalty = query_system_drive_penalty(drive);
    CloseHandle(drive);
    switch (*bus) {
    case BusTypeNvme:
    case BusTypeSata:
    case BusTypeSas:
    case BusTypeAta:
        return *penalty >= 0;
    default:
        return false;
    }
}

static bool check_storage_case(const char *path, bool expected_known,
                               bool expected_rotational, const char *label)
{
    bool known = false;
    bool rotational = profile_storage(path, &known);
    return check(known == expected_known && rotational == expected_rotational, label);
}

static bool benchmark_storage(const wchar_t *missing, bool report)
{
    char absent[4 * MAX_PATH], guid_path[4 * MAX_PATH];
    wchar_t guid[MAX_PATH];
    LARGE_INTEGER frequency, start, end;
    int bus, penalty;
    bool expected_known = system_drive_storage(&bus, &penalty);
    bool expected_rotational = expected_known && penalty == 1;
    bool setup = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, missing, -1,
                                     absent, sizeof(absent), NULL, NULL) &&
                 GetVolumeNameForVolumeMountPointW(L"C:\\", guid, MAX_PATH) &&
                 WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, guid, -1,
                                     guid_path, sizeof(guid_path), NULL, NULL);
    if (!check(setup && QueryPerformanceFrequency(&frequency) &&
               QueryPerformanceCounter(&start), "storage benchmark setup"))
        return false;
    bool known = false;
    bool rotational = profile_storage("C:\\", &known);
    if (!check(QueryPerformanceCounter(&end), "storage benchmark clock"))
        return false;
    if (report)
        printf("storage C: oracle_BusType=%d oracle_IncursSeekPenalty=%d rotational_known=%d "
               "rotational=%d probe_us=%.1f\n", bus, penalty, known, rotational,
               (end.QuadPart - start.QuadPart) * 1000000.0 / frequency.QuadPart);
    if (!check(known == expected_known && rotational == expected_rotational,
               "drive-root profile matches direct C: device queries"))
        return false;
    return check_storage_case("\\\\?\\C:\\", expected_known, expected_rotational,
                              "extended drive-root profile matches direct C: device queries") &&
           check_storage_case(guid_path, expected_known, expected_rotational,
                              "volume GUID profile matches direct C: device queries") &&
           check_storage_case("\\\\server\\share\\dir", false, false, "UNC datadir is unknown") &&
           check_storage_case(absent, false, false, "missing datadir is unknown") &&
           check_storage_case("\xff", false, false, "invalid UTF-8 datadir is unknown");
}

static bool check_unavailable_unchanged(int source, int destination, bool report)
{
    HANDLE handle = (HANDLE)_get_osfhandle(destination);
    FILE_BASIC_INFO before, after;
    LARGE_INTEGER size;
    if (!check(GetFileInformationByHandleEx(handle, FileBasicInfo, &before,
                                           sizeof(before)), "initial destination metadata"))
        return false;
    enum platform_file_clone_result result = platform_file_clone_fd(source, destination);
    bool ok = check(result == PLATFORM_FILE_CLONE_UNAVAILABLE &&
                    GetFileSizeEx(handle, &size) && size.QuadPart == 0 &&
                    GetFileInformationByHandleEx(handle, FileBasicInfo, &after,
                                                 sizeof(after)) &&
                    before.CreationTime.QuadPart == after.CreationTime.QuadPart &&
                    before.LastAccessTime.QuadPart == after.LastAccessTime.QuadPart &&
                    before.LastWriteTime.QuadPart == after.LastWriteTime.QuadPart &&
                    before.ChangeTime.QuadPart == after.ChangeTime.QuadPart &&
                    before.FileAttributes == after.FileAttributes,
                    "unsupported volume preserves empty destination and metadata");
    if (ok && report) printf("clone result=UNAVAILABLE destination_bytes=0 metadata_unchanged=1\n");
    return ok;
}

static bool check_supported_clone(int source, int destination)
{
    char data[sizeof(payload)];
    if (!check(platform_file_clone_fd(source, destination) == PLATFORM_FILE_CLONE_CLONED &&
               _filelengthi64(destination) == sizeof(payload) &&
               _lseeki64(source, 0, SEEK_CUR) == 2 &&
               _lseeki64(destination, 0, SEEK_CUR) == 3 &&
               _lseeki64(destination, 0, SEEK_SET) == 0 &&
               _read(destination, data, sizeof(data)) == sizeof(data) &&
               memcmp(data, payload, sizeof(data)) == 0,
               "block clone copies the unaligned final cluster"))
        return false;
    return check(_lseeki64(destination, 0, SEEK_SET) == 0 &&
                 _write(destination, "X", 1) == 1 &&
                 _lseeki64(source, 0, SEEK_SET) == 0 &&
                 _read(source, data, sizeof(data)) == sizeof(data) &&
                 memcmp(data, payload, sizeof(data)) == 0,
                 "clone writes leave source data intact");
}

static bool check_clone_refusals(int source, int destination, const wchar_t *dest_path,
                                 const wchar_t *link_path)
{
    if (!check(platform_file_clone_fd(-1, destination) == PLATFORM_FILE_CLONE_REFUSED &&
               platform_file_clone_fd(source, INT_MAX) == PLATFORM_FILE_CLONE_REFUSED &&
               platform_file_clone_fd(source, source) == PLATFORM_FILE_CLONE_REFUSED,
               "invalid descriptor and same file refusal"))
        return false;

    int pipe_fds[2];
    if (!check(_pipe(pipe_fds, 4096, _O_BINARY) == 0, "pipe fixture")) return false;
    enum platform_file_clone_result pipe = platform_file_clone_fd(pipe_fds[0], destination);
    _close(pipe_fds[0]);
    _close(pipe_fds[1]);
    if (!check(pipe == PLATFORM_FILE_CLONE_REFUSED, "non-disk descriptor refusal"))
        return false;

    if (!check(_write(destination, "X", 1) == 1 &&
               platform_file_clone_fd(source, destination) == PLATFORM_FILE_CLONE_REFUSED &&
               _filelengthi64(destination) == 1 &&
               _chsize_s(destination, 0) == 0, "non-empty destination refusal"))
        return false;

    if (!check(CreateHardLinkW(link_path, dest_path, NULL), "hardlink fixture"))
        return false;
    bool refused = platform_file_clone_fd(source, destination) == PLATFORM_FILE_CLONE_REFUSED;
    return check(DeleteFileW(link_path) && refused && _filelengthi64(destination) == 0,
                 "hardlinked destination refusal");
}

static bool check_clone_access(int source, int destination,
                               const wchar_t *source_path, const wchar_t *dest_path)
{
    int write_only = _wopen(source_path, _O_WRONLY | _O_BINARY);
    int read_only = _wopen(dest_path, _O_RDONLY | _O_BINARY);
    bool ok = check(write_only >= 0 && read_only >= 0, "descriptor access fixtures") &&
              check(platform_file_clone_fd(write_only, destination) ==
                        PLATFORM_FILE_CLONE_REFUSED &&
                    platform_file_clone_fd(source, read_only) ==
                        PLATFORM_FILE_CLONE_REFUSED &&
                    platform_file_clone_fd(read_only, destination) ==
                        PLATFORM_FILE_CLONE_REFUSED,
                    "descriptor access and same identity through distinct handles");
    if (write_only >= 0) ok = check(_close(write_only) == 0, "close write-only source") && ok;
    if (read_only >= 0) ok = check(_close(read_only) == 0, "close read-only destination") && ok;
    return ok;
}

static bool write_clone_payload(const wchar_t *source_path)
{
    int writer = _wopen(source_path, _O_WRONLY | _O_BINARY);
    if (!check(writer >= 0, "open fixture writer")) return false;
    bool ok = check(_write(writer, payload, sizeof(payload)) == sizeof(payload),
                    "clone source write");
    return check(_close(writer) == 0, "close fixture writer") && ok;
}

static bool check_clone_pair(int source, int destination, const wchar_t *source_path,
                             const wchar_t *dest_path, const wchar_t *link_path,
                             bool report)
{
    DWORD caps;
    wchar_t filesystem[32];
    HANDLE handle = (HANDLE)_get_osfhandle(destination);
    if (!check(GetVolumeInformationByHandleW(handle, NULL, 0, NULL, NULL, &caps,
                                             filesystem, 32), "fixture volume"))
        return false;
    bool supported = (caps & FILE_SUPPORTS_BLOCK_REFCOUNTING) != 0;
    if (report) printf("clone filesystem=%ls block_refcounting=%d\n", filesystem, supported);
    enum platform_file_clone_result empty = platform_file_clone_fd(source, destination);
    if (!check(empty == (supported ? PLATFORM_FILE_CLONE_CLONED :
                         PLATFORM_FILE_CLONE_UNAVAILABLE) &&
               _filelengthi64(destination) == 0, "zero-byte source") ||
        !write_clone_payload(source_path) ||
        !check_clone_refusals(source, destination, dest_path, link_path) ||
        !check_clone_access(source, destination, source_path, dest_path) ||
        !check(_lseeki64(source, 2, SEEK_SET) == 2 &&
               _lseeki64(destination, 3, SEEK_SET) == 3, "clone fixture offsets"))
        return false;
    if (supported) return check_supported_clone(source, destination);
    return check_unavailable_unchanged(source, destination, report) &&
           check(_lseeki64(source, 0, SEEK_CUR) == 2 &&
                 _lseeki64(destination, 0, SEEK_CUR) == 3, "fallback preserves offsets");
}

static const FILETIME changed_write_time = {
    .dwLowDateTime = 0x12345678, .dwHighDateTime = 0x01da0000,
};
static unsigned simulated_extents;

static bool simulate_clone_extent(void *source, void *destination,
                                  int64_t offset, int64_t count)
{
    LARGE_INTEGER staged;
    if (!check(count == 4096 && offset == (int64_t)simulated_extents * count &&
               GetFileSizeEx(destination, &staged) && staged.QuadPart == 8192,
               "extent runs with staged destination EOF"))
        return false;
    HANDLE writer = ReOpenFile(source, GENERIC_WRITE,
                               FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, 0);
    bool denied = writer == INVALID_HANDLE_VALUE && GetLastError() == ERROR_SHARING_VIOLATION;
    if (writer != INVALID_HANDLE_VALUE) CloseHandle(writer);
    if (!check(denied, "source denies new writers during every extent")) return false;
    simulated_extents++;
    return true;
}

static bool simulate_changed_extent(void *source, void *destination,
                                    int64_t offset, int64_t count)
{
    if (!simulate_clone_extent(source, destination, offset, count)) return false;
    if (offset == 0) {
        /* A metadata-only handle can change the timestamp under the data
         * guard. Exercise the same-size post-clone check independently. */
        HANDLE metadata = ReOpenFile(source, FILE_WRITE_ATTRIBUTES,
                                     FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, 0);
        if (!check(metadata != INVALID_HANDLE_VALUE, "open metadata-only handle"))
            return false;
        bool changed = SetFileTime(metadata, NULL, NULL, &changed_write_time);
        return check(CloseHandle(metadata) && changed, "change source write time");
    }
    return true;
}

static bool check_guard_unavailable(int source, int destination, const char *reason)
{
    HANDLE file = (HANDLE)_get_osfhandle(destination);
    FILE_BASIC_INFO before, after;
    if (!check(GetFileInformationByHandleEx(file, FileBasicInfo, &before, sizeof(before)),
               "read destination metadata before guard refusal"))
        return false;
    simulated_extents = 0;
    return check(platform_file_clone_windows_for_testing(source, destination,
                                                          simulate_clone_extent) ==
                     PLATFORM_FILE_CLONE_UNAVAILABLE &&
                 simulated_extents == 0 && _filelengthi64(destination) == 0 &&
                 GetFileInformationByHandleEx(file, FileBasicInfo, &after, sizeof(after)) &&
                 before.ChangeTime.QuadPart == after.ChangeTime.QuadPart &&
                 before.LastWriteTime.QuadPart == after.LastWriteTime.QuadPart, reason);
}

static bool check_guard_writers(int source, int destination, const wchar_t *source_path)
{
    HANDLE writer = CreateFileW(source_path, GENERIC_READ | GENERIC_WRITE,
                                FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                                OPEN_EXISTING, 0, NULL);
    if (!check(writer != INVALID_HANDLE_VALUE, "open data writer")) return false;
    FILE_END_OF_FILE_INFO eof = {.EndOfFile.QuadPart = 4097};
    bool ok = check(SetFileInformationByHandle(writer, FileEndOfFileInfo, &eof, sizeof(eof)),
                    "create two-extent fixture") &&
              check_guard_unavailable(source, destination, "open writer prevents EOF staging");
    HANDLE mapping = CreateFileMappingW(writer, NULL, PAGE_READWRITE, 0, 0, NULL);
    ok = check(CloseHandle(writer), "close data writer") && ok;
    if (!check(mapping != NULL, "create writable mapping")) return false;
    void *view = MapViewOfFile(mapping, FILE_MAP_WRITE, 0, 0, 0);
    ok = check(CloseHandle(mapping), "close mapping handle") && ok;
    if (!check(view != NULL, "map writable view")) return false;
    ((char *)view)[0] = 'M';
    ok = check_guard_unavailable(source, destination,
                                 "writable view prevents EOF staging after handle closure") && ok;
    return check(UnmapViewOfFile(view), "unmap writable view") && ok;
}

static bool check_clone_simulated_extents(int source, int destination, HANDLE file)
{
    simulated_extents = 0;
    enum platform_file_clone_result stable =
        platform_file_clone_windows_for_testing(source, destination, simulate_clone_extent);
    if (!check(stable == PLATFORM_FILE_CLONE_CLONED && simulated_extents == 2 &&
               _filelengthi64(destination) == 4097 && _chsize_s(destination, 0) == 0,
               "stable source completes both extents"))
        return false;

    FILETIME before, after;
    if (!check(GetFileTime(file, NULL, NULL, &before) &&
               CompareFileTime(&before, &changed_write_time) != 0, "initial write time"))
        return false;
    simulated_extents = 0;
    enum platform_file_clone_result changed =
        platform_file_clone_windows_for_testing(source, destination, simulate_changed_extent);
    bool time_ok = GetFileTime(file, NULL, NULL, &after) &&
                   CompareFileTime(&after, &changed_write_time) == 0;
    return check(changed == PLATFORM_FILE_CLONE_REFUSED && simulated_extents == 2 &&
                 time_ok && _filelengthi64(source) == 4097 &&
                 _filelengthi64(destination) == 0,
                 "same-size write-time change between extents rolls back EOF");
}

static bool check_clone_stability(int source, int destination, const wchar_t *source_path,
                                  bool report)
{
    if (!check(_chsize_s(destination, 0) == 0, "empty destination for stability tests") ||
        !check_guard_writers(source, destination, source_path))
        return false;

    HANDLE file = (HANDLE)_get_osfhandle(source);
    OVERLAPPED lock = {0};
    if (!check(LockFileEx(file, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY,
                          0, MAXDWORD, MAXDWORD, &lock), "hold exclusive source range"))
        return false;
    bool ok = check_guard_unavailable(source, destination,
                                      "exclusive source range prevents EOF staging");
    ok = check(UnlockFileEx(file, 0, MAXDWORD, MAXDWORD, &lock), "release exclusive range") && ok;
    ok = check_clone_simulated_extents(source, destination, file) && ok;
    if (ok && report)
        printf("clone writer_guard=PASS mapped_writer_guard=PASS lock_conflict=PASS "
               "same_size_rollback=PASS\n");
    return ok;
}

static bool check_clone(const wchar_t *source_path, const wchar_t *dest_path,
                        const wchar_t *link_path, bool report)
{
    int flags = _O_CREAT | _O_EXCL | _O_RDWR | _O_BINARY;
    int created = _wopen(source_path, flags, _S_IREAD | _S_IWRITE);
    if (!check(created >= 0, "create clone source") ||
        !check(_close(created) == 0, "close initial source writer"))
        return false;
    int source = _wopen(source_path, _O_RDONLY | _O_BINARY);
    int destination = _wopen(dest_path, flags, _S_IREAD | _S_IWRITE);
    bool ok = check(source >= 0 && destination >= 0, "clone fixture descriptors") &&
              check_clone_pair(source, destination, source_path, dest_path, link_path,
                               report) &&
              check_clone_stability(source, destination, source_path, report);
    if (destination >= 0) ok = check(_close(destination) == 0, "close destination") && ok;
    if (source >= 0) ok = check(_close(source) == 0, "close source") && ok;
    return ok;
}

static bool remove_fixture_file(const wchar_t *path)
{
    return DeleteFileW(path) || GetLastError() == ERROR_FILE_NOT_FOUND;
}

static bool run_in_directory(const wchar_t *directory, bool report)
{
    wchar_t source[MAX_PATH], dest[MAX_PATH], link[MAX_PATH];
    if (!check(swprintf(source, MAX_PATH, L"%ls\\src", directory) > 0 &&
               swprintf(dest, MAX_PATH, L"%ls\\dest", directory) > 0 &&
               swprintf(link, MAX_PATH, L"%ls\\link", directory) > 0,
               "temporary file paths"))
        return false;
    bool ok = check_storage_paths() && check_storage_responses() &&
              benchmark_storage(source, report) &&
              check_clone(source, dest, link, report);
    ok = check(remove_fixture_file(source), "remove source") && ok;
    ok = check(remove_fixture_file(dest), "remove destination") && ok;
    return check(remove_fixture_file(link), "remove hardlink") && ok;
}

static bool run_fixture(bool report)
{
    wchar_t temp[MAX_PATH], directory[MAX_PATH];
    DWORD length = GetTempPathW(MAX_PATH, temp);
    if (!check(length > 0 && length < MAX_PATH &&
               GetTempFileNameW(temp, L"zms", 0, directory) &&
               DeleteFileW(directory) && CreateDirectoryW(directory, NULL),
               "temporary directory"))
        return false;
    bool ok = run_in_directory(directory, report);
    bool removed = RemoveDirectoryW(directory);
    DWORD attributes = GetFileAttributesW(directory);
    bool clean = removed && attributes == INVALID_FILE_ATTRIBUTES &&
                 GetLastError() == ERROR_FILE_NOT_FOUND;
    if (report) printf("temp leftovers=%d\n", clean ? 0 : 1);
    return check(clean, "temporary directory and contents removed") && ok;
}

int main(void)
{
    /* Prime CRT fd handling, Win32 metadata, topology and process counters. */
    DWORD before, after;
    PROCESS_MEMORY_COUNTERS_EX warmup = {0};
    if (!run_fixture(false) ||
        !check(memory_sample(&warmup) &&
               GetProcessHandleCount(GetCurrentProcess(), &before), "warmup and handle baseline"))
        return 1;
    bool ok = benchmark_allocator(true);
    ok = run_fixture(true) && ok;
    if (!check(GetProcessHandleCount(GetCurrentProcess(), &after), "final handle count"))
        return 1;
    printf("handle delta=%lld\n", (long long)after - before);
    return check(after == before, "zero handle delta") && ok ? 0 : 1;
}
