/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Native NTFS acceptance for the app launch record lifecycle. */
#include "command/native_app_launch.h"
#include "models/activerecord.h"
#include "platform/private_directory.h"
#include "platform/private_file.h"
#include "platform/windows_path.h"

#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <winioctl.h>

#define REQUIRE(expr) do { \
    if (!(expr)) { \
        fprintf(stderr, "app_launch_record_windows:%d: %s (errno=%d, win32=%lu)\n", \
                __LINE__, #expr, errno, (unsigned long)GetLastError()); \
        return false; \
    } \
} while (0)

struct callback_probe {
    const char *state;
    unsigned before_saves, after_saves;
    bool veto, observed;
};

struct fixture {
    wchar_t root[MAX_PATH], parent[MAX_PATH], dir[MAX_PATH], pid[MAX_PATH], junction[MAX_PATH];
    wchar_t marker[MAX_PATH];
    char state[APP_LAUNCH_PATH_MAX], record[APP_LAUNCH_PATH_MAX];
    char junction_path[APP_LAUNCH_PATH_MAX];
    struct callback_probe callbacks;
    bool root_created;
};

struct ar_callbacks *db_app_launch_record_callbacks(void);

static const struct app_launch_record initial = {
    .id = "fixture-app", .pid = 123, .start_time = UINT64_MAX,
    .executable = "C:\\Applications\\Caf\xc3\xa9 Space\\demo.exe", .confined_proof = true
};

static const char initial_text[] = "zcl.app_pid.v1\npid=123\n"
    "start_time=18446744073709551615\n"
    "executable=C:\\Applications\\Caf\xc3\xa9 Space\\demo.exe\nproof=confirmed\n";

static bool setup_fixture(struct fixture *f)
{
    wchar_t temp[MAX_PATH], volume[MAX_PATH], filesystem[16];
    char root[APP_LAUNCH_PATH_MAX];
    DWORD length = GetTempPathW(MAX_PATH, temp);
    REQUIRE(length > 0 && length < MAX_PATH);
    REQUIRE(GetVolumePathNameW(temp, volume, MAX_PATH));
    REQUIRE(GetVolumeInformationW(volume, NULL, 0, NULL, NULL, NULL,
                                  filesystem, sizeof(filesystem) / sizeof(*filesystem)));
    REQUIRE(wcscmp(filesystem, L"NTFS") == 0);
    int n = swprintf(f->root, MAX_PATH, L"%lsz23-app-record-%lu-%llu", temp,
                     (unsigned long)GetCurrentProcessId(),
                     (unsigned long long)GetTickCount64());
    REQUIRE(n > 0 && n < MAX_PATH);
    n = swprintf(f->parent, MAX_PATH, L"%ls\\z23 caf\u00e9", f->root);
    REQUIRE(n > 0 && n < MAX_PATH);
    n = swprintf(f->dir, MAX_PATH, L"%ls\\private-state", f->parent);
    REQUIRE(n > 0 && n < MAX_PATH);
    n = swprintf(f->pid, MAX_PATH, L"%ls\\fixture-app.pid", f->dir);
    REQUIRE(n > 0 && n < MAX_PATH);
    n = swprintf(f->junction, MAX_PATH, L"%ls\\junction", f->root);
    REQUIRE(n > 0 && n < MAX_PATH);
    n = swprintf(f->marker, MAX_PATH, L"%ls\\marker", f->junction);
    REQUIRE(n > 0 && n < MAX_PATH);
    REQUIRE(platform_windows_copy_utf8(f->dir, f->state, sizeof(f->state)));
    REQUIRE(platform_windows_copy_utf8(f->pid, f->record, sizeof(f->record)));
    REQUIRE(platform_windows_copy_utf8(f->junction, f->junction_path, sizeof(f->junction_path)));
    REQUIRE(platform_windows_copy_utf8(f->root, root, sizeof(root)));
    REQUIRE(platform_private_directory_create(root));
    f->root_created = true;
    return true;
}

static bool record_matches(const char *state, const struct app_launch_record *expected)
{
    struct app_launch_record actual;
    return app_launch_record_load(state, expected->id, &actual) &&
           strcmp(actual.id, expected->id) == 0 && actual.pid == expected->pid &&
           actual.start_time == expected->start_time &&
           strcmp(actual.executable, expected->executable) == 0 &&
           actual.confined_proof == expected->confined_proof;
}

static bool load_refused(const char *state, const char *id)
{
    struct app_launch_record rec;
    unsigned char zero[sizeof(rec)] = {0};
    memset(&rec, 0x5a, sizeof(rec));
    return !app_launch_record_load(state, id, &rec) && memcmp(&rec, zero, sizeof(rec)) == 0;
}

static bool before_save(void *record, void *context)
{
    (void)record;
    struct callback_probe *probe = context;
    probe->before_saves++;
    return !probe->veto;
}

static void after_save(void *record, void *context)
{
    struct callback_probe *probe = context;
    probe->after_saves++;
    probe->observed = probe->before_saves >= probe->after_saves && record_matches(probe->state, record);
}

static bool private_record_matches(const char *path, const char *expected)
{
    struct platform_private_file file;
    char text[256];
    uint64_t size = 0;
    platform_private_file_init(&file);
    REQUIRE(platform_private_file_open_observation(path, &file));
    bool ok = platform_private_file_validate_owner_private(&file) &&
              platform_private_file_size(&file, &size) && size == strlen(expected) &&
              size < sizeof(text) && platform_private_file_read_at(&file, text, (size_t)size, 0) &&
              memcmp(text, expected, (size_t)size) == 0;
    platform_private_file_close(&file);
    REQUIRE(ok);
    return true;
}

static bool check_roundtrip(struct fixture *f)
{
    struct callback_probe *probe = &f->callbacks;
    REQUIRE(app_launch_record_remove(f->state, initial.id));
    REQUIRE(app_launch_state_dir_ready(f->state));
    REQUIRE(app_launch_state_dir_ready(f->state));
    uintptr_t directory = 0;
    REQUIRE(platform_private_directory_open_validated_traverse(f->state, &directory));
    platform_private_directory_close(directory);
    REQUIRE(app_launch_record_save(f->state, &initial));
    REQUIRE(probe->before_saves == 1 && probe->after_saves == 1 && probe->observed);
    REQUIRE(record_matches(f->state, &initial));
    REQUIRE(private_record_matches(f->record, initial_text));

    struct app_launch_record updated = {.id = "fixture-app", .pid = 234, .start_time = 1,
        .executable = "d:/Apps/Caf\xc3\xa9 Space/demo.exe", .confined_proof = false};
    probe->veto = true;
    REQUIRE(!app_launch_record_save(f->state, &updated));
    probe->veto = false;
    REQUIRE(probe->before_saves == 2 && probe->after_saves == 1 && record_matches(f->state, &initial));
    REQUIRE(app_launch_record_save(f->state, &updated));
    REQUIRE(probe->before_saves == 3 && probe->after_saves == 2 && probe->observed);
    REQUIRE(record_matches(f->state, &updated));
    REQUIRE(private_record_matches(f->record, "zcl.app_pid.v1\npid=234\nstart_time=1\n"
                                   "executable=d:/Apps/Caf\xc3\xa9 Space/demo.exe\n"));
    REQUIRE(app_launch_record_remove(f->state, initial.id));
    REQUIRE(app_launch_record_remove(f->state, initial.id));
    REQUIRE(load_refused(f->state, initial.id));
    puts("PASS save, load, overwrite, remove, callbacks, format and private ACLs");
    return true;
}

static bool check_validation(const struct fixture *f)
{
    static const char *const paths[] = {
        "app.exe", "C:app.exe", "\\app.exe", "/app.exe", "C:\\dir/../app.exe",
        "C:/dir\\..\\app.exe", "C:/dir/..", "\\\\server\\share\\app.exe",
        "\\\\?\\C:\\app.exe", "\\\\.\\C:\\app.exe", "C:\\bad\tname.exe",
        "C:/bad\nname.exe", "C:\\bad\x7f" "name.exe"
    };
    unsigned callbacks = f->callbacks.before_saves;
    struct app_launch_record rec = initial;
    for (size_t i = 0; i < sizeof(paths) / sizeof(*paths); i++) {
        size_t length = strlen(paths[i]);
        REQUIRE(length < sizeof(rec.executable));
        memcpy(rec.executable, paths[i], length + 1);
        REQUIRE(!app_launch_record_save(f->state, &rec));
    }
    rec = initial;
    memcpy(rec.id, "Bad/Id", sizeof("Bad/Id"));
    REQUIRE(!app_launch_record_save(f->state, &rec));
    REQUIRE(load_refused(f->state, rec.id));
    REQUIRE(!app_launch_record_remove(f->state, rec.id));
    rec = initial;
    rec.pid = 1;
    REQUIRE(!app_launch_record_save(f->state, &rec));
    rec.pid = 0;
    REQUIRE(!app_launch_record_save(f->state, &rec));
    rec.pid = initial.pid;
    rec.start_time = 0;
    REQUIRE(!app_launch_record_save(f->state, &rec));
    REQUIRE(f->callbacks.before_saves == callbacks);
    puts("PASS invalid ids, process identity and executable paths refused");
    return true;
}

static bool put_record(const char *path, const void *data, size_t size)
{
    struct platform_private_file file;
    platform_private_file_init(&file);
    if (!platform_private_file_create(path, &file))
        return false;
    bool ok = platform_private_file_write_at(&file, data, size, 0);
    platform_private_file_close(&file);
    return ok;
}

static bool check_bad_bytes(const struct fixture *f, const void *data, size_t size)
{
    return put_record(f->record, data, size) && load_refused(f->state, initial.id) &&
           app_launch_record_remove(f->state, initial.id);
}

static bool check_malformed(const struct fixture *f)
{
    static const char *const malformed[] = {
        "", "bad-schema\n", "zcl.app_pid.v1\npid=123\n",
        "zcl.app_pid.v1\npid=1\nstart_time=1\nexecutable=C:/app.exe\n",
        "zcl.app_pid.v1\npid=2\nstart_time=-1\nexecutable=C:/app.exe\n",
        "zcl.app_pid.v1\npid=2\nstart_time=1\nexecutable=C:/dir/../app.exe\n"
    };
    for (size_t i = 0; i < sizeof(malformed) / sizeof(*malformed); i++)
        REQUIRE(check_bad_bytes(f, malformed[i], strlen(malformed[i])));

    char oversized[4096];
    memset(oversized, '\n', sizeof(oversized));
    memcpy(oversized, initial_text, sizeof(initial_text) - 1);
    REQUIRE(check_bad_bytes(f, oversized, sizeof(oversized)));
    memcpy(oversized, initial_text, sizeof(initial_text));
    REQUIRE(check_bad_bytes(f, oversized, sizeof(initial_text) + 1));
    puts("PASS malformed, embedded NUL and oversized records refused with zeroed output");
    return true;
}

static bool directory_entries(const struct fixture *f, unsigned expected)
{
    wchar_t pattern[MAX_PATH];
    int n = swprintf(pattern, MAX_PATH, L"%ls\\*", f->dir);
    REQUIRE(n > 0 && n < MAX_PATH);
    WIN32_FIND_DATAW item;
    HANDLE find = FindFirstFileW(pattern, &item);
    REQUIRE(find != INVALID_HANDLE_VALUE);
    unsigned count = 0;
    bool expected_names = true;
    do {
        if (wcscmp(item.cFileName, L".") == 0 || wcscmp(item.cFileName, L"..") == 0)
            continue;
        count++;
        expected_names &= wcscmp(item.cFileName, L"fixture-app.pid") == 0;
    } while (FindNextFileW(find, &item));
    DWORD error = GetLastError();
    REQUIRE(FindClose(find) && error == ERROR_NO_MORE_FILES);
    REQUIRE(count == expected && expected_names);
    return true;
}

static bool set_reparse(const wchar_t *path, void *buffer, DWORD length, DWORD flags)
{
    HANDLE handle = CreateFileW(path, GENERIC_WRITE, 0, NULL, OPEN_EXISTING,
                               FILE_FLAG_OPEN_REPARSE_POINT | flags, NULL);
    REQUIRE(handle != INVALID_HANDLE_VALUE);
    DWORD written = 0;
    bool set = DeviceIoControl(handle, FSCTL_SET_REPARSE_POINT, buffer, length,
                               NULL, 0, &written, NULL) != 0;
    DWORD error = GetLastError();
    bool closed = CloseHandle(handle) != 0;
    SetLastError(error);
    REQUIRE(set && closed);
    DWORD attrs = GetFileAttributesW(path);
    REQUIRE(attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_REPARSE_POINT));
    return true;
}

static bool make_junction(const wchar_t *path, const wchar_t *target)
{
    struct {
        DWORD tag;
        WORD length, reserved, substitute_offset, substitute_length, print_offset, print_length;
        wchar_t names[MAX_PATH * 2 + 8];
    } data = {.tag = IO_REPARSE_TAG_MOUNT_POINT};
    size_t length = wcslen(target);
    memcpy(data.names, L"\\??\\", 4 * sizeof(wchar_t));
    memcpy(data.names + 4, target, (length + 1) * sizeof(wchar_t));
    data.substitute_length = (WORD)((length + 4) * sizeof(wchar_t));
    data.print_offset = data.substitute_length + sizeof(wchar_t);
    data.print_length = (WORD)(length * sizeof(wchar_t));
    memcpy((BYTE *)data.names + data.print_offset, target, (length + 1) * sizeof(wchar_t));
    data.length = (WORD)(8 + data.print_offset + data.print_length + sizeof(wchar_t));
    REQUIRE(CreateDirectoryW(path, NULL));
    REQUIRE(set_reparse(path, &data, 8u + data.length, FILE_FLAG_BACKUP_SEMANTICS));
    return true;
}

static bool check_state_path_refused(const struct fixture *f, const char *path)
{
    char trailing[APP_LAUNCH_PATH_MAX];
    int n = snprintf(trailing, sizeof(trailing), "%s/", path);
    REQUIRE(n > 0 && (size_t)n < sizeof(trailing));
    errno = ERANGE;
    REQUIRE(!app_launch_state_dir_ready(path) && errno == EACCES);
    struct app_launch_record update = initial;
    update.pid++;
    REQUIRE(!app_launch_record_save(trailing, &update));
    REQUIRE(load_refused(trailing, initial.id));
    REQUIRE(!app_launch_record_remove(trailing, initial.id));
    REQUIRE(private_record_matches(f->record, initial_text));
    REQUIRE(directory_entries(f, 1));
    return true;
}

static bool check_junctions(const struct fixture *f)
{
    REQUIRE(make_junction(f->junction, f->dir));
    REQUIRE(check_state_path_refused(f, f->junction_path));
    REQUIRE(RemoveDirectoryW(f->junction));

    REQUIRE(make_junction(f->junction, f->parent));
    char through_junction[APP_LAUNCH_PATH_MAX];
    int n = snprintf(through_junction, sizeof(through_junction), "%s/private-state",
                     f->junction_path);
    REQUIRE(n > 0 && (size_t)n < sizeof(through_junction));
    REQUIRE(record_matches(f->state, &initial));
    REQUIRE(check_state_path_refused(f, through_junction));
    REQUIRE(RemoveDirectoryW(f->junction));
    puts("PASS ready, save, load and remove refuse final and intermediate junctions");
    return true;
}

static bool check_blocked_publication(const struct fixture *f, DWORD flags)
{
    HANDLE held = CreateFileW(f->pid, GENERIC_READ, FILE_SHARE_READ, NULL,
                              OPEN_EXISTING, flags, NULL);
    REQUIRE(held != INVALID_HANDLE_VALUE);
    unsigned saved = f->callbacks.after_saves;
    struct app_launch_record update = initial;
    update.pid++;
    bool refused = !app_launch_record_save(f->state, &update);
    REQUIRE(CloseHandle(held));
    REQUIRE(refused && f->callbacks.after_saves == saved);
    REQUIRE(directory_entries(f, 1));
    return true;
}

static bool check_destination_junction(const struct fixture *f)
{
    static const char marker[] = "outside the pid state directory";
    char target_marker[APP_LAUNCH_PATH_MAX];
    REQUIRE(platform_windows_copy_utf8(f->marker, target_marker, sizeof(target_marker)));
    REQUIRE(CreateDirectoryW(f->junction, NULL));
    REQUIRE(put_record(target_marker, marker, sizeof(marker) - 1));
    REQUIRE(make_junction(f->pid, f->junction));
    REQUIRE(load_refused(f->state, initial.id));
    REQUIRE(!app_launch_record_remove(f->state, initial.id));
    REQUIRE(check_blocked_publication(f,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT));
    DWORD attrs = GetFileAttributesW(f->pid);
    REQUIRE(attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_REPARSE_POINT));
    REQUIRE(app_launch_record_save(f->state, &initial));
    REQUIRE(private_record_matches(f->record, initial_text));
    REQUIRE(private_record_matches(target_marker, marker));
    REQUIRE(directory_entries(f, 1));
    REQUIRE(app_launch_record_remove(f->state, initial.id));
    REQUIRE(DeleteFileW(f->marker));
    REQUIRE(RemoveDirectoryW(f->junction));
    return true;
}

static bool check_file_reparse(const struct fixture *f)
{
    struct {
        DWORD tag;
        WORD length, reserved;
        GUID guid;
        BYTE data[1];
    } reparse = {.tag = 0x42, .length = 1,
        .guid = {0xcd42551a, 0x19a3, 0x4b0f, {0x89, 0xbd, 0x58, 0x2c, 0x58, 0x79, 0x6c, 0x85}},
        .data = {0x5a}};
    REQUIRE(set_reparse(f->pid, &reparse, (DWORD)(reparse.data - (BYTE *)&reparse) + 1u, 0));
    REQUIRE(load_refused(f->state, initial.id));
    REQUIRE(!app_launch_record_remove(f->state, initial.id));
    REQUIRE(app_launch_record_save(f->state, &initial));
    DWORD attrs = GetFileAttributesW(f->pid);
    REQUIRE(attrs != INVALID_FILE_ATTRIBUTES && !(attrs & FILE_ATTRIBUTE_REPARSE_POINT));
    REQUIRE(private_record_matches(f->record, initial_text));
    REQUIRE(directory_entries(f, 1));
    REQUIRE(app_launch_record_remove(f->state, initial.id));
    return true;
}

static bool check_blocked_replace(const struct fixture *f)
{
    REQUIRE(check_blocked_publication(f, 0));
    REQUIRE(private_record_matches(f->record, initial_text));
    return true;
}

static bool run_tests(struct fixture *f)
{
    struct ar_callbacks *cbs = db_app_launch_record_callbacks();
    f->callbacks.state = f->state;
    ar_callbacks_set_ctx(cbs, &f->callbacks);
    REQUIRE(ar_register_before_save(cbs, before_save));
    REQUIRE(ar_register_after_save(cbs, after_save));
    REQUIRE(check_roundtrip(f));
    REQUIRE(check_validation(f));
    REQUIRE(check_malformed(f));
    REQUIRE(app_launch_record_save(f->state, &initial));
    REQUIRE(directory_entries(f, 1));
    REQUIRE(check_blocked_replace(f));
    REQUIRE(check_junctions(f));
    REQUIRE(check_file_reparse(f));
    REQUIRE(check_destination_junction(f));
    REQUIRE(directory_entries(f, 0));
    puts("PASS NTFS entry-only reparse replacement, blocked rename and zero temporary siblings");
    return true;
}

static bool cleanup_fixture(const struct fixture *f)
{
    if (!f->root_created)
        return true;
    (void)DeleteFileW(f->pid);
    (void)RemoveDirectoryW(f->pid);
    DWORD attrs = GetFileAttributesW(f->junction);
    if (attrs != INVALID_FILE_ATTRIBUTES && !(attrs & FILE_ATTRIBUTE_REPARSE_POINT))
        (void)DeleteFileW(f->marker);
    (void)RemoveDirectoryW(f->junction);
    (void)RemoveDirectoryW(f->dir);
    (void)RemoveDirectoryW(f->parent);
    REQUIRE(RemoveDirectoryW(f->root));
    return true;
}

int main(void)
{
    struct fixture f = {0};
    DWORD before = 0, after = 0;
    /* The fixture's ACL setup and one warmup save/remove initialize Windows
     * security and pthread/event mutex handles before counting launcher
     * handles across every test case (handle delta must stay exactly zero). */
    if (!setup_fixture(&f) ||
        !app_launch_state_dir_ready(f.state) ||
        !app_launch_record_save(f.state, &initial) ||
        !app_launch_record_remove(f.state, initial.id) ||
        !RemoveDirectoryW(f.dir)) {
        (void)cleanup_fixture(&f);
        return 1;
    }
    if (!GetProcessHandleCount(GetCurrentProcess(), &before)) {
        fputs("Could not count initial handles\n", stderr);
        (void)cleanup_fixture(&f);
        return 1;
    }
    bool ok = run_tests(&f);
    ok = cleanup_fixture(&f) && ok;
    if (!GetProcessHandleCount(GetCurrentProcess(), &after)) {
        fputs("Could not count final handles\n", stderr);
        return 1;
    }
    printf("Process handle delta = %lld (%lu -> %lu)\n", (long long)after - before,
           (unsigned long)before, (unsigned long)after);
    return ok && before == after ? 0 : 1;
}
