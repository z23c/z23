/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Exercise the production fleet requester against an isolated NTFS pairing. */
#include "command/native_dev_fleet_job.h"
#include "command/native_pair_common.h"
#include "base/hex.h"
#include "base/serialize_le.h"
#include "platform/os_proc.h"
#include "platform/positioned_file.h"
#include "platform/private_directory.h"
#include "platform/private_file.h"
#include "platform/temp_directory.h"
#include "platform/windows_path.h"
#include "services/device_identity.h"
#include "sha3/sha3.h"

#include <stdio.h>
#include <winioctl.h>

static unsigned failures;

static void check(bool ok, const char *description)
{
    if (!ok) {
        fprintf(stderr, "FAIL %s (Win32 %lu)\n", description, (unsigned long)GetLastError());
        ++failures;
    }
}

static bool join(char path[PAIR_PATH_MAX], const char *dir, const char *leaf)
{
    int n = snprintf(path, PAIR_PATH_MAX, "%s\\%s", dir, leaf);
    return n > 0 && n < PAIR_PATH_MAX;
}

static bool set_env_path(const wchar_t *name, const char *dir)
{
    wchar_t wide[PAIR_PATH_MAX];
    return MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, dir, -1, wide, PAIR_PATH_MAX) > 0 &&
           SetEnvironmentVariableW(name, wide);
}

static bool write_fixture(const char *dir, const char *leaf, const void *data, size_t size)
{
    char path[PAIR_PATH_MAX];
    struct platform_private_file file;
    platform_private_file_init(&file);
    bool ok = join(path, dir, leaf) && platform_private_file_create(path, &file) &&
              (!size || platform_private_file_write_at(&file, data, size, 0));
    platform_private_file_close(&file);
    return ok;
}

static const uint8_t peer_key[32] = {0x71};

/* Windows reads already provisioned profiles and grants. Seed their existing
 * on-disk formats here because native publication refuses Windows. */
static bool fixture_identity(const char *profile, struct device_pairing_store *store)
{
    const uint8_t secret[32] = {0x22};
    static const uint8_t public_key[32] = {
        0x0f, 0x52, 0x4b, 0xef, 0x7e, 0x12, 0x25, 0x8f,
        0xd9, 0xee, 0xfc, 0xd9, 0xe4, 0x68, 0xb2, 0x1e,
        0x54, 0x3d, 0x90, 0xcc, 0x4a, 0x54, 0xb3, 0x47,
        0xf4, 0x8c, 0xc5, 0x96, 0x9f, 0xeb, 0xf4, 0x32
    };
    uint8_t publication[40] = {'Z', '2', '3', 'O', 'W', 'N', 1, 0};
    struct device_identity identity;
    struct device_identity_publication_report report;
    memcpy(publication + 8, public_key, sizeof(public_key));
    if (!write_fixture(profile, "v2_identity.key", secret, sizeof(secret)) ||
        !write_fixture(profile, "owner-device.profile", publication, sizeof(publication)) ||
        !write_fixture(profile, "authority.lock", NULL, 0)) return false;
    bool ok = device_identity_open(&identity, profile, false, &report).ok &&
              device_identity_pair_store(&identity, peer_key, store).ok;
    device_identity_close(&identity);
    return ok;
}

static bool fixture_grant(const char *profile, uint64_t now, bool active, char root[65])
{
    struct device_pairing_store store;
    if (!fixture_identity(profile, &store)) return false;
    uint8_t wire[304] = {'Z', '2', '3', 'D', 'E', 'V', 5, 0};
    memcpy(wire + 8, store.profile, 32);
    memcpy(wire + 40, store.local_key, 32);
    memcpy(wire + 72, peer_key, 32);
    zcl_write_u64_le(wire + 104, now - 3600);
    zcl_write_u64_le(wire + 112, active ? now + 3600 : now - 1);
    zcl_write_u64_le(wire + 120, active ? 0 : now - 1);
    zcl_write_u64_le(wire + 128, active ? 0 : 1);
    zcl_write_u64_le(wire + 136, DEVICE_PAIRING_CAP_HOST_FORWARD);
    zcl_write_u16_le(wire + 146, 2200);
    zcl_write_u64_le(wire + 152, DEVICE_PAIRING_HOST_SHAKE256_WRAP_PSK);
    wire[160] = 0x42;
    zcl_write_u64_le(wire + 192, 1);
    bool local_first = memcmp(store.local_key, peer_key, 32) < 0;
    memcpy(wire + 200, local_first ? store.local_key : peer_key, 32);
    memcpy(wire + 232, local_first ? peer_key : store.local_key, 32);
    zcl_sha3_256(wire, 272, wire + 272);
    uint8_t digest[32];
    zcl_sha3_256(wire, sizeof(wire), digest);
    zcl_hex_encode(digest, sizeof(digest), root);
    char peer[65], leaf[72];
    zcl_hex_encode(peer_key, sizeof(peer_key), peer);
    int n = snprintf(leaf, sizeof(leaf), "%s.grant", peer);
    return n > 0 && (size_t)n < sizeof(leaf) && write_fixture(profile, leaf, wire, sizeof(wire));
}

static bool fixture_route(const char *dir, const char *profile, const char *id, const char *root)
{
    struct json_value route = {0};
    char peer[65], text[4096];
    zcl_hex_encode(peer_key, sizeof(peer_key), peer);
    json_set_object(&route);
    bool ok = json_push_kv_str(&route, "directory", profile) &&
              json_push_kv_str(&route, "route_id", id) &&
              json_push_kv_str(&route, "route_address", "10.23.0.1") &&
              json_push_kv_str(&route, "peer_key", peer) &&
              json_push_kv_str(&route, "expected_root", root) &&
              json_push_kv_int(&route, "route_port", 443) &&
              json_push_kv_int(&route, "target_port", 2200);
    size_t n = ok ? json_write(&route, text, sizeof(text)) : 0;
    json_free(&route);
    return n > 0 && n < sizeof(text) && write_fixture(dir, "client.json", text, n);
}

static bool fixture_epoch(const char *state, const char *leaf, const char *id, bool active)
{
    char dir[PAIR_PATH_MAX], profile[PAIR_PATH_MAX], root[65];
    return join(dir, state, leaf) && platform_private_directory_create(dir) &&
           join(profile, dir, "profile") && platform_private_directory_create(profile) &&
           fixture_grant(profile, pair_now(), active, root) && fixture_route(dir, profile, id, root);
}

static bool fixture_junction(const char *path, const char *target)
{
    wchar_t link[32768];
    struct {
        DWORD tag;
        WORD length, reserved, substitute_offset, substitute_length, print_offset, print_length;
        wchar_t name[PAIR_PATH_MAX + 4];
    } data = {.tag = IO_REPARSE_TAG_MOUNT_POINT};
    int n = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, target, -1, data.name + 4, PAIR_PATH_MAX);
    if (n <= 0 || !platform_windows_wide_path(path, link) || !CreateDirectoryW(link, NULL)) return false;
    wmemcpy(data.name, L"\\??\\", 4);
    for (wchar_t *p = data.name + 4; *p; ++p)
        if (*p == L'/') *p = L'\\';
    data.substitute_length = (WORD)((n + 3) * sizeof(wchar_t));
    data.print_offset = data.substitute_length + sizeof(wchar_t);
    data.length = (WORD)(8 + data.print_offset + sizeof(wchar_t));
    HANDLE handle = CreateFileW(link, GENERIC_WRITE, 0, NULL, OPEN_EXISTING,
                               FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, NULL);
    if (handle == INVALID_HANDLE_VALUE) return false;
    DWORD bytes;
    bool ok = DeviceIoControl(handle, FSCTL_SET_REPARSE_POINT, &data, 8u + data.length,
                              NULL, 0, &bytes, NULL) != 0;
    CloseHandle(handle);
    return ok;
}

static bool fixture_file_reparse(const char *path)
{
    wchar_t wide[32768];
    if (!platform_windows_wide_path(path, wide)) return false;
    HANDLE handle = CreateFileW(wide, GENERIC_WRITE, 0, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
    if (handle == INVALID_HANDLE_VALUE) return false;
    /* A private, non-Microsoft reparse tag tests a file without symlink privilege. */
    struct {
        DWORD tag;
        WORD length, reserved;
        GUID id;
        DWORD payload;
    } data = {0x00000042, sizeof(DWORD), 0, {0x67a21c42, 0xb5fc, 0x4c92, {0x91}}, 0};
    DWORD bytes;
    bool ok = DeviceIoControl(handle, FSCTL_SET_REPARSE_POINT, &data, sizeof(data),
                              NULL, 0, &bytes, NULL) != 0;
    CloseHandle(handle);
    return ok;
}

static bool remove_tree(const char *path);

static bool remove_children(const char *dir, const wchar_t *pattern)
{
    WIN32_FIND_DATAW entry;
    HANDLE find = FindFirstFileW(pattern, &entry);
    if (find == INVALID_HANDLE_VALUE) return GetLastError() == ERROR_FILE_NOT_FOUND;
    bool ok = true;
    do {
        if (wcscmp(entry.cFileName, L".") == 0 || wcscmp(entry.cFileName, L"..") == 0) continue;
        char leaf[1024], child[PAIR_PATH_MAX];
        if (!platform_windows_copy_utf8(entry.cFileName, leaf, sizeof(leaf)) ||
            !join(child, dir, leaf) || !remove_tree(child)) ok = false;
    } while (FindNextFileW(find, &entry));
    DWORD error = GetLastError();
    FindClose(find);
    return ok && error == ERROR_NO_MORE_FILES;
}

static bool remove_tree(const char *path)
{
    wchar_t wide[32768], pattern[32768];
    char search[PAIR_PATH_MAX];
    if (!platform_windows_wide_path(path, wide)) return false;
    DWORD attrs = GetFileAttributesW(wide);
    if (attrs == INVALID_FILE_ATTRIBUTES) return false;
    if (!(attrs & FILE_ATTRIBUTE_DIRECTORY)) return DeleteFileW(wide) != 0;
    if (!(attrs & FILE_ATTRIBUTE_REPARSE_POINT) &&
        (!join(search, path, "*") || !platform_windows_wide_path(search, pattern) ||
         !remove_children(path, pattern))) return false;
    return RemoveDirectoryW(wide) != 0;
}

static void test_carrier(void)
{
    char self[PAIR_PATH_MAX], expected[PAIR_PATH_MAX], actual[PAIR_PATH_MAX];
    bool have_self = os_proc_exe_path(self, sizeof(self));
    char *leaf = have_self ? strrchr(self, '\\') : NULL;
    if (leaf) *leaf = '\0';
    check(leaf && join(expected, self, "z23.exe") &&
          zcl_fleet_job_tunnel_carrier(actual, sizeof(actual)) && !strcmp(actual, expected), "carrier beside executable");
    check(!zcl_fleet_job_tunnel_carrier(actual, 4), "carrier capacity");
}

static void test_default_path(const char *root, const char *home, const char *state)
{
    char actual[PAIR_PATH_MAX];
    check(pair_default_state_dir(actual) && !strcmp(actual, state), "Unicode LOCALAPPDATA state directory");
    const char *invalid[] = {"relative", "C:relative", "C:\\a\\..\\b", "C:/a/../b", "\\\\server\\share", "\\\\?\\C:\\state", "C:\\a\x7f"};
    for (size_t i = 0; i < sizeof(invalid) / sizeof(*invalid); ++i)
        check(set_env_path(L"LOCALAPPDATA", invalid[i]) && !pair_default_state_dir(actual), "invalid LOCALAPPDATA refused");
    check(set_env_path(L"LOCALAPPDATA", home), "restore fixture LOCALAPPDATA");
    char override[PAIR_PATH_MAX];
    check(join(override, root, "z23-tunnel") && set_env_path(L"ZCL_STATE_ROOT", root) &&
          pair_default_state_dir(actual) && !strcmp(actual, override), "ZCL_STATE_ROOT override");
    check(SetEnvironmentVariableW(L"ZCL_STATE_ROOT", NULL) != 0, "clear fixture override");
    char too_long[PAIR_PATH_MAX];
    memset(too_long, 'a', sizeof(too_long));
    memcpy(too_long, "C:/", 3);
    too_long[PAIR_PATH_MAX - 64] = '\0';
    check(!pair_path_ok(too_long), "overlength path refused");
    check(pair_path_ok("C:/Work/Pair State"), "drive-absolute forward slash path accepted");
}

static void check_keys(const char *epoch, const char *route)
{
    char key[PAIR_PATH_MAX], terminal[PAIR_PATH_MAX], job[PAIR_PATH_MAX], slash[PAIR_PATH_MAX];
    check(join(terminal, epoch, "terminal.key") && join(job, epoch, "job.key"), "key fixture paths");
    check(zcl_fleet_job_tunnel_key(route, key, sizeof(key)) && !strcmp(key, terminal), "terminal.key backslash path");
    check(zcl_fleet_job_tunnel_job_key(route, key, sizeof(key)) && !strcmp(key, job), "job.key backslash path");
    memcpy(slash, route, strlen(route) + 1);
    for (char *p = slash; *p; ++p)
        if (*p == '\\') *p = '/';
    check(zcl_fleet_job_tunnel_key(slash, key, sizeof(key)) && !strcmp(key, terminal), "terminal.key forward slash path");
    check(zcl_fleet_job_tunnel_job_key(slash, key, sizeof(key)) && !strcmp(key, job), "job.key forward slash path");
    check(zcl_fleet_job_tunnel_key_available(terminal), "regular terminal.key");
    check(zcl_fleet_job_tunnel_key_available(job), "regular job.key");
    check(join(key, epoch, "missing.key") && !zcl_fleet_job_tunnel_key_available(key), "missing key refused");
    check(!zcl_fleet_job_tunnel_key_available(epoch), "directory key refused");
}

static void test_unsafe_key_paths(void)
{
    char key[PAIR_PATH_MAX];
    const char *paths[] = {"C:\\client.json", "C:\\\\client.json", "C:\\a\\..\\client.json", "C:/a/../client.json"};
    for (size_t i = 0; i < sizeof(paths) / sizeof(*paths); ++i) {
        check(!zcl_fleet_job_tunnel_key(paths[i], key, sizeof(key)), "unsafe terminal.key path refused");
        check(!zcl_fleet_job_tunnel_job_key(paths[i], key, sizeof(key)), "unsafe job.key path refused");
    }
}

static void test_route(const char *state, const char *route)
{
    char actual[PAIR_PATH_MAX];
    uint32_t epochs[PAIR_EPOCH_LIST_MAX];
    struct pair_active_route active;
    check(!zcl_fleet_job_tunnel_route("r1", actual, sizeof(actual)), "Windows dispatch refused while transports are unsupported");
    check(pair_dir_max(state, "r1") == 3, "highest epoch directory");
    size_t count = pair_epoch_list(state, "r1", epochs, PAIR_EPOCH_LIST_MAX);
    check(count == 3 && epochs[0] == 1 && epochs[1] == 2 && epochs[2] == 3, "numeric epoch enumeration");
    check(pair_active_route_find(state, "r1", pair_now(), &active) && active.epoch == 2 &&
          !strcmp(active.route_file, route) && !strcmp(active.route_id, "client-r1-e2") &&
          active.route_port == 443 && active.target_port == 2200,
          "active route facts and newer revoked epoch skipped");
    check(!pair_active_route_find(state, "r1", pair_now() + 7200, &active), "expired or revoked grants refused");
    check(pair_epoch_list(state, "r1", epochs, 1) == 1 && epochs[0] == 3, "bounded list keeps latest epoch");
}

static void test_exec(void)
{
    char out[2048], long_arg[1100];
    const char *head = "0123456789abcdef0123456789abcdef01234567";
    const char *bundle = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const char *linux_start = "[\"/opt/z23-dev\",\"dev\",\"fleet\",\"job\",\"--operation=start\",\"--cwd=/wrk/z23\","
        "\"--expected_head=0123456789abcdef0123456789abcdef01234567\",\"--task=test\",\"--group=pair_renew\","
        "\"--bundle_sha256=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\",\"--no_cache=true\",\"--json\"]";
    const char *windows_start = "[\"C:\\\\bin\\\\z23-dev.exe\",\"dev\",\"fleet\",\"job\",\"--operation=start\",\"--cwd=C:\\\\wrk\\\\z23\","
        "\"--expected_head=0123456789abcdef0123456789abcdef01234567\",\"--task=test\",\"--json\"]";
    check(zcl_fleet_job_tunnel_exec(out, sizeof(out), "/opt/z23-dev", "start", "/wrk/z23", head,
                                   "test", "pair_renew", bundle, "", 0, true) && !strcmp(out, linux_start), "Linux start payload");
    check(zcl_fleet_job_tunnel_exec(out, sizeof(out), "C:\\bin\\z23-dev.exe", "start", "C:\\wrk\\z23", head,
                                   "test", "", "", "", 0, false) && !strcmp(out, windows_start), "Windows start payload");
    check(zcl_fleet_job_tunnel_exec(out, sizeof(out), "C:/bin/z23-dev.exe", "wait", "", "", "", "", "", "abc", 21, false) &&
          !strcmp(out, "[\"C:/bin/z23-dev.exe\",\"dev\",\"fleet\",\"job\",\"--operation=wait\",\"--job_id=abc\",\"--timeout_s=21\",\"--json\"]"), "Windows wait payload");
    check(zcl_fleet_job_tunnel_exec(out, sizeof(out), "/opt/z23-dev", "cancel", "", "", "", "", "", "abc", 0, false) &&
          !strcmp(out, "[\"/opt/z23-dev\",\"dev\",\"fleet\",\"job\",\"--operation=cancel\",\"--job_id=abc\",\"--json\"]"), "Linux cancel payload");
    check(zcl_fleet_job_tunnel_exec(out, sizeof(out), "/opt/z23-dev", "wait", "", "", "", "", "", "abc", 21, false) &&
          !strcmp(out, "[\"/opt/z23-dev\",\"dev\",\"fleet\",\"job\",\"--operation=wait\",\"--job_id=abc\",\"--timeout_s=21\",\"--json\"]"), "Linux wait payload");
    check(zcl_fleet_job_tunnel_exec(out, sizeof(out), "C:/bin/z23-dev.exe", "cancel", "", "", "", "", "", "abc", 0, false) &&
          !strcmp(out, "[\"C:/bin/z23-dev.exe\",\"dev\",\"fleet\",\"job\",\"--operation=cancel\",\"--job_id=abc\",\"--json\"]"), "Windows cancel payload");
    check(!zcl_fleet_job_tunnel_exec(out, strlen(linux_start), "/opt/z23-dev", "start", "/wrk/z23", head,
                                    "test", "pair_renew", bundle, "", 0, true), "exec buffer truncation refused");
    memset(long_arg, 'a', sizeof(long_arg) - 1);
    long_arg[sizeof(long_arg) - 1] = '\0';
    char large[4096];
    check(!zcl_fleet_job_tunnel_exec(large, sizeof(large), long_arg, "start", long_arg, head,
                                    "test", "", "", "", 0, false), "exec carrier limit refused");
}

struct fixture {
    char root[PLATFORM_TEMP_PATH_MAX], home[PAIR_PATH_MAX], state[PAIR_PATH_MAX];
    char epoch[PAIR_PATH_MAX], route[PAIR_PATH_MAX], via_junction[PAIR_PATH_MAX];
    char state_junction[PAIR_PATH_MAX], key_junction[PAIR_PATH_MAX], reparse_file[PAIR_PATH_MAX];
};

static bool fixture_create(struct fixture *f)
{
    wchar_t volume[4] = {(wchar_t)f->root[0], L':', L'\\', 0}, fs[16];
    if (!GetVolumeInformationW(volume, NULL, 0, NULL, NULL, NULL, fs, 16) || wcscmp(fs, L"NTFS")) return false;
    return join(f->home, f->root, "Pair \xE9\x9B\xAA") && platform_private_directory_create(f->home) &&
           set_env_path(L"LOCALAPPDATA", f->home) && SetEnvironmentVariableW(L"ZCL_STATE_ROOT", NULL) &&
           join(f->state, f->home, "z23-tunnel") && platform_private_directory_create(f->state) &&
           fixture_epoch(f->state, "r1-e1", "client-r1-e1", false) &&
           fixture_epoch(f->state, "r1-e2", "client-r1-e2", true) &&
           fixture_epoch(f->state, "r1-e3", "client-r1-e3", false) &&
           join(f->epoch, f->state, "r1-e2") && join(f->route, f->epoch, "client.json") &&
           write_fixture(f->epoch, "terminal.key", "terminal", 8) && write_fixture(f->epoch, "job.key", "job", 3);
}

static bool fixture_reparse_points(struct fixture *f)
{
    char home_junction[PAIR_PATH_MAX];
    return join(home_junction, f->root, "junction-home") && fixture_junction(home_junction, f->home) &&
           join(f->via_junction, home_junction, "z23-tunnel") &&
           join(f->state_junction, f->root, "junction-state") && fixture_junction(f->state_junction, f->state) &&
           join(f->key_junction, f->epoch, "junction.key") && fixture_junction(f->key_junction, f->home) &&
           join(f->reparse_file, f->epoch, "reparse.key") && fixture_file_reparse(f->reparse_file);
}

static void test_reparse_points(const struct fixture *f)
{
    struct pair_active_route active;
    check(!pair_active_route_find(f->state_junction, "r1", pair_now(), &active), "state junction refused");
    check(!pair_active_route_find(f->via_junction, "r1", pair_now(), &active), "intermediate state junction refused");
    check(!zcl_fleet_job_tunnel_key_available(f->key_junction), "key junction refused");
    check(!zcl_fleet_job_tunnel_key_available(f->reparse_file), "regular-file reparse point refused as a key");
}

static size_t fixture_read_route(const char *route, char text[4096])
{
    struct platform_positioned_file file;
    platform_positioned_file_init(&file);
    int64_t n = platform_positioned_file_open(&file, route) ? platform_positioned_file_read(&file, text, 4096, 0) : -1;
    platform_positioned_file_close(&file);
    return n > 0 && n < 4096 ? (size_t)n : 0;
}

static void test_route_refusals(const struct fixture *f)
{
    wchar_t route[32768];
    struct pair_epoch epoch;
    char text[4096];
    size_t size = fixture_read_route(f->route, text);
    if (!size || !platform_windows_wide_path(f->route, route) || !DeleteFileW(route)) {
        check(false, "prepare malformed route fixtures");
        return;
    }
    check(fixture_junction(f->route, f->home), "route junction fixture");
    check(!pair_epoch_load_meta(f->state, "r1", 2, &epoch), "route junction refused");
    check(RemoveDirectoryW(route) && fixture_file_reparse(f->route), "file reparse route fixture");
    check(!pair_epoch_load_meta(f->state, "r1", 2, &epoch), "regular-file reparse route refused");
    text[size] = '\0';
    check(DeleteFileW(route) && write_fixture(f->epoch, "client.json", text, size + 1), "NUL route fixture");
    check(!pair_epoch_load_meta(f->state, "r1", 2, &epoch), "embedded NUL route refused");
    memset(text + size, ' ', sizeof(text) - size);
    check(DeleteFileW(route) && write_fixture(f->epoch, "client.json", text, sizeof(text)), "oversize route fixture");
    check(!pair_epoch_load_meta(f->state, "r1", 2, &epoch), "oversize route refused");
}

static void test_grant_junction(const struct fixture *f)
{
    char profile[PAIR_PATH_MAX], target[PAIR_PATH_MAX];
    wchar_t profile_wide[32768], target_wide[32768];
    bool moved = join(profile, f->epoch, "profile") && join(target, f->epoch, "profile-real") &&
                 platform_windows_wide_path(profile, profile_wide) && platform_windows_wide_path(target, target_wide) &&
                 MoveFileW(profile_wide, target_wide);
    check(moved, "move valid profile for junction fixture");
    if (!moved) return;
    bool junction = fixture_junction(profile, target);
    struct pair_active_route active;
    check(junction, "create intermediate junction to the valid grant");
    if (junction)
        check(!pair_active_route_find(f->state, "r1", pair_now(), &active), "grant profile junction refused");
    bool restored = RemoveDirectoryW(profile_wide) && MoveFileW(target_wide, profile_wide);
    check(restored, "restore real grant profile");
    if (restored)
        check(pair_active_route_find(f->state, "r1", pair_now(), &active) && active.epoch == 2,
              "restored profile provides the active grant");
}

static void run_requester_checks(const struct fixture *f)
{
    test_carrier();
    test_default_path(f->root, f->home, f->state);
    test_route(f->state, f->route);
    check_keys(f->epoch, f->route);
    test_unsafe_key_paths();
    test_exec();
    test_reparse_points(f);
}

int main(void)
{
    struct fixture f = {0};
    if (!platform_temp_directory_create("z23-fleet-job-", f.root, sizeof(f.root))) {
        check(false, "create scratch directory");
        return 1;
    }
    bool ready = fixture_create(&f) && fixture_reparse_points(&f);
    check(ready, "create NTFS pairing fixture");
    if (ready) run_requester_checks(&f); /* Warm library and process handles. */
    DWORD before = 0, after = 0;
    check(GetProcessHandleCount(GetCurrentProcess(), &before) != 0, "capture handle baseline");
    if (ready) {
        run_requester_checks(&f);
        test_grant_junction(&f);
        test_route_refusals(&f);
    }
    check(remove_tree(f.root), "remove scratch directory");
    check(GetProcessHandleCount(GetCurrentProcess(), &after) != 0 && before == after, "exact handle balance");
    wchar_t root[32768];
    bool removed = platform_windows_wide_path(f.root, root) && GetFileAttributesW(root) == INVALID_FILE_ATTRIBUTES &&
                   GetLastError() == ERROR_FILE_NOT_FOUND;
    check(removed, "no scratch directory left behind");
    printf("fleet_job_tunnel_windows_acceptance: %s, handle delta = %ld, temp leftovers = %u\n",
           failures ? "FAIL" : "PASS", (long)after - (long)before, removed ? 0u : 1u);
    return failures ? 1 : 0;
}
