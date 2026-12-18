/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Exercise verified package checkout on native NTFS. */
#include "base/hex.h"
#include "chain/chainparams.h"
#include "keys/key_io.h"
#include "sha3/sha3.h"
#include "platform/directory_transaction.h"
#include "platform/private_directory.h"
#include "platform/private_file.h"
#include "platform/windows_path.h"
#include "vcs/package_checkout.h"
#include "vcs/package_manifest.h"

#include <stdio.h>
#include <stdlib.h>
#include <winioctl.h>

struct fixture {
    char root[MAX_PATH * 3];
    char parent[MAX_PATH * 3 + 16];
    struct vcs_package_store *store;
};

static const uint8_t first[] = "first file\r\n";
static const uint8_t second[] = {0, 10, 13, 26, 255};

/* This fixture has an empty release history. The real store recovery code
 * links these unrelated release paths, which must never execute here. */
enum vcs_package_release_error vcs_package_release_parse(
    const uint8_t *wire, size_t wire_len, struct vcs_package_release *out)
{
    (void)wire; (void)wire_len; (void)out;
    fputs("unexpected call: vcs_package_release_parse\n", stderr);
    exit(2);
}

enum vcs_package_release_error vcs_package_release_id(
    const struct vcs_package_release *release, uint8_t out[32])
{
    (void)release; (void)out;
    fputs("unexpected call: vcs_package_release_id\n", stderr);
    exit(2);
}

const char *vcs_package_release_error_string(enum vcs_package_release_error error)
{
    (void)error;
    fputs("unexpected call: vcs_package_release_error_string\n", stderr);
    exit(2);
}

enum vcs_package_release_error vcs_package_release_verify(
    const struct vcs_package_release *release)
{
    (void)release;
    fputs("unexpected call: vcs_package_release_verify\n", stderr);
    exit(2);
}

bool decode_destination(const char *str, const unsigned char *pubkey_prefix,
                        size_t pfx_len, const unsigned char *script_prefix,
                        size_t spfx_len, struct tx_destination *dest)
{
    (void)str; (void)pubkey_prefix; (void)pfx_len;
    (void)script_prefix; (void)spfx_len; (void)dest;
    fputs("unexpected call: decode_destination\n", stderr);
    exit(2);
}

static bool fixture_root(struct fixture *f)
{
    wchar_t home[MAX_PATH], root[MAX_PATH], volume[MAX_PATH], fs[16];
    DWORD n = GetEnvironmentVariableW(L"USERPROFILE", home, MAX_PATH);
    if (!n || n >= MAX_PATH ||
        !GetVolumePathNameW(home, volume, MAX_PATH) ||
        !GetVolumeInformationW(volume, NULL, 0, NULL, NULL, NULL, fs, 16) ||
        wcscmp(fs, L"NTFS") != 0) return false;
    int written = swprintf(root, MAX_PATH, L"%ls\\z23-checkout-%lu-%llu", home,
                           (unsigned long)GetCurrentProcessId(),
                           (unsigned long long)GetTickCount64());
    return written > 0 && written < MAX_PATH &&
        platform_windows_copy_utf8(root, f->root, sizeof(f->root)) &&
        platform_private_directory_create(f->root);
}

static bool admit(struct vcs_package_store *store, const char *one,
                  const char *two, uint32_t mode, bool chunks, uint8_t root[32])
{
    memset(root, 0, 32);
    struct vcs_package_manifest manifest;
    vcs_package_manifest_init(&manifest);
    uint8_t *wire = NULL, hash1[32], hash2[32];
    size_t len = 0;
    bool ok = vcs_package_chunk_hash(first, sizeof(first), hash1) &&
        vcs_package_chunk_hash(second, sizeof(second), hash2) &&
        vcs_package_manifest_add(&manifest, one, mode, sizeof(first), hash1, 1) &&
        vcs_package_manifest_add(&manifest, two, VCS_PACKAGE_MODE_FILE,
                                 sizeof(second), hash2, 1) &&
        vcs_package_manifest_serialize(&manifest, &wire, &len) &&
        vcs_package_store_put_manifest(store, wire, len, root) == VCS_PACKAGE_STORE_OK;
    free(wire);
    vcs_package_manifest_free(&manifest);
    if (!ok || !chunks) return ok;
    return vcs_package_store_put_chunk(store, root, one, 0, first,
                                       sizeof(first)) == VCS_PACKAGE_STORE_OK &&
        vcs_package_store_put_chunk(store, root, two, 0, second,
                                    sizeof(second)) == VCS_PACKAGE_STORE_OK;
}

static bool absent(const char *path)
{
    wchar_t wide[32768];
    return platform_windows_wide_path(path, wide) &&
        GetFileAttributesW(wide) == INVALID_FILE_ATTRIBUTES &&
        GetLastError() == ERROR_FILE_NOT_FOUND;
}

static bool entries(const char *root, unsigned expected)
{
    char glob[1024];
    snprintf(glob, sizeof(glob), "%s/*", root);
    wchar_t wide[32768];
    if (!platform_windows_wide_path(glob, wide)) return false;
    WIN32_FIND_DATAW item;
    HANDLE find = FindFirstFileW(wide, &item);
    if (find == INVALID_HANDLE_VALUE) return !expected && GetLastError() == ERROR_FILE_NOT_FOUND;
    unsigned count = 0;
    do {
        if (wcscmp(item.cFileName, L".") && wcscmp(item.cFileName, L"..")) count++;
    } while (FindNextFileW(find, &item));
    bool ok = GetLastError() == ERROR_NO_MORE_FILES;
    return FindClose(find) && ok && count == expected;
}

static bool file_matches(const char *dest, const char *relative,
                         const uint8_t *expected, size_t length)
{
    char path[1024];
    snprintf(path, sizeof(path), "%s/%s", dest, relative);
    uint8_t data[64], actual[32], want[32];
    uint64_t size = 0;
    struct platform_private_file file;
    platform_private_file_init(&file);
    bool ok = platform_private_file_open_observation(path, &file) &&
        platform_private_file_validate_owner_private(&file) &&
        platform_private_file_size(&file, &size) && size == length &&
        platform_private_file_read_at(&file, data, length, 0);
    platform_private_file_close(&file);
    if (!ok) return false;
    zcl_sha3_256(data, length, actual);
    zcl_sha3_256(expected, length, want);
    return memcmp(actual, want, sizeof(actual)) == 0;
}

static bool private_dir(const char *base, const char *rel)
{
    char path[1024];
    snprintf(path, sizeof(path), "%s/%s", base, rel);
    uintptr_t handle = 0;
    bool ok = platform_private_directory_open_validated(path, &handle);
    if (ok) platform_private_directory_close(handle);
    return ok;
}

static bool checked_checkout(const struct fixture *f, const uint8_t root[32],
    const char *dest, struct vcs_package_checkout_metrics *metrics,
    enum vcs_package_checkout_result *result)
{
    *result = VCS_PACKAGE_CHECKOUT_NULL;
    DWORD before = 0, after = 0;
    if (!GetProcessHandleCount(GetCurrentProcess(), &before)) return false;
    *result = vcs_package_checkout(f->store, root, dest, metrics);
    if (!GetProcessHandleCount(GetCurrentProcess(), &after)) return false;
    if (before == after) return true;
    fprintf(stderr, "checkout handle count changed for %s (%lu -> %lu)\n", dest,
            (unsigned long)before, (unsigned long)after);
    return false;
}

static bool positive(const struct fixture *f, const uint8_t root[32])
{
    char dest[1024];
    snprintf(dest, sizeof(dest), "%s/tree", f->parent);
    struct vcs_package_checkout_metrics metrics;
    enum vcs_package_checkout_result rc;
    bool handles = checked_checkout(f, root, dest, &metrics, &rc);
    printf("verified checkout: %s\n", vcs_package_checkout_result_string(rc));
    if (!handles || rc != VCS_PACKAGE_CHECKOUT_OK) return false;
    return metrics.files == 2 && metrics.chunks == 2 &&
        metrics.bytes == sizeof(first) + sizeof(second) &&
        private_dir(f->parent, "tree") && private_dir(dest, "src/nested") &&
        file_matches(dest, "src/first.c", first, sizeof(first)) &&
        file_matches(dest, "src/nested/second.c", second, sizeof(second)) &&
        entries(f->parent, 1) && entries(dest, 1);
}

static bool refused(const struct fixture *f, const uint8_t root[32],
                    const char *leaf, enum vcs_package_checkout_result expected)
{
    char dest[1024];
    snprintf(dest, sizeof(dest), "%s/%s", f->parent, leaf);
    enum vcs_package_checkout_result rc;
    if (!checked_checkout(f, root, dest, NULL, &rc)) return false;
    if (rc != expected) {
        fprintf(stderr, "%s: got %s, expected %s\n", leaf,
                vcs_package_checkout_result_string(rc),
                vcs_package_checkout_result_string(expected));
        return false;
    }
    return true;
}

static bool bad_names(const struct fixture *f, const uint8_t good[32])
{
    const char *paths[][2] = {
        {"dir/NUL.txt", "other"}, {"dir/end.", "other"},
        {"Foo.c", "foo.c"}, {"Dir/a", "dir/b"},
        {"same", "same/child"}
    };
    uint8_t root[32];
    for (size_t i = 0; i < sizeof(paths) / sizeof(paths[0]); i++) {
        if (!admit(f->store, paths[i][0], paths[i][1], VCS_PACKAGE_MODE_FILE, true, root) ||
            !refused(f, root, "invalid", VCS_PACKAGE_CHECKOUT_DESTINATION) ||
            !entries(f->parent, 1)) return false;
    }
    return !vcs_package_path_valid("dir/stream:ads") &&
        refused(f, good, "tree:ads", VCS_PACKAGE_CHECKOUT_DESTINATION) &&
        refused(f, good, "./invalid", VCS_PACKAGE_CHECKOUT_DESTINATION) &&
        refused(f, good, "../publish/invalid", VCS_PACKAGE_CHECKOUT_DESTINATION) &&
        admit(f->store, "exec", "other", VCS_PACKAGE_MODE_EXECUTABLE, true, root) &&
        refused(f, root, "invalid", VCS_PACKAGE_CHECKOUT_DESTINATION) &&
        entries(f->parent, 1);
}

static bool broken_chunk(const struct fixture *f, const uint8_t root[32],
                         bool corrupt)
{
    char cas[1024], dest[1024], hex[65];
    uint8_t hash[32];
    zcl_sha3_256(second, sizeof(second), hash);
    zcl_hex_encode(hash, sizeof(hash), hex);
    snprintf(cas, sizeof(cas), "%s/cas/sha3/%.2s/%s",
             vcs_package_store_root_dir(f->store), hex, hex);
    snprintf(dest, sizeof(dest), "%s/broken", f->parent);
    wchar_t wide[32768];
    if (!platform_windows_wide_path(cas, wide)) return false;
    if (corrupt) {
        struct platform_private_file file;
        platform_private_file_init(&file);
        bool ok = platform_private_file_open_locked(cas, &file) &&
            platform_private_file_write_at(&file, first, sizeof(second), 0);
        platform_private_file_close(&file);
        if (!ok) return false;
    } else if (!DeleteFileW(wide)) return false;
    return refused(f, root, "broken", VCS_PACKAGE_CHECKOUT_CHUNK) &&
        absent(dest) && entries(f->parent, 1);
}

static bool fixture_junction(const wchar_t *path, const wchar_t *target)
{
    struct {
        DWORD tag;
        USHORT length, reserved, sub_offset, sub_length, print_offset, print_length;
        wchar_t names[2 * MAX_PATH + 8];
    } reparse = {.tag = IO_REPARSE_TAG_MOUNT_POINT};
    size_t count = wcslen(target);
    if (count >= MAX_PATH) return false;
    wmemcpy(reparse.names, L"\\??\\", 4);
    wmemcpy(reparse.names + 4, target, count + 1);
    wmemcpy(reparse.names + 5 + count, target, count + 1);
    reparse.sub_length = (USHORT)((count + 4) * sizeof(wchar_t));
    reparse.print_offset = (USHORT)(reparse.sub_length + sizeof(wchar_t));
    reparse.print_length = (USHORT)(count * sizeof(wchar_t));
    reparse.length = (USHORT)(8 + reparse.print_offset + reparse.print_length + sizeof(wchar_t));
    HANDLE dir = CreateFileW(path, GENERIC_WRITE, 0, NULL, OPEN_EXISTING,
                             FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, NULL);
    if (dir == INVALID_HANDLE_VALUE) return false;
    DWORD bytes = 0;
    bool ok = DeviceIoControl(dir, FSCTL_SET_REPARSE_POINT, &reparse,
                              8u + reparse.length, NULL, 0, &bytes, NULL) != 0;
    CloseHandle(dir);
    return ok;
}

static bool reparse_refused(const struct fixture *f, const uint8_t root[32])
{
    char junction[1024], through[1024], nested[1024];
    snprintf(junction, sizeof(junction), "%s/junction", f->parent);
    snprintf(through, sizeof(through), "%s/through", f->parent);
    snprintf(nested, sizeof(nested), "%s/tree/through", f->parent);
    wchar_t link[32768], target[MAX_PATH];
    if (!platform_windows_wide_path(junction, link) ||
        !MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, f->parent, -1, target, MAX_PATH) ||
        !CreateDirectoryW(link, NULL)) return false;
    for (wchar_t *c = target; *c; c++) if (*c == L'/') *c = L'\\';
    bool ok = fixture_junction(link, target) &&
        refused(f, root, "junction", VCS_PACKAGE_CHECKOUT_DESTINATION) &&
        refused(f, root, "junction/through", VCS_PACKAGE_CHECKOUT_DESTINATION) &&
        refused(f, root, "junction/tree/through", VCS_PACKAGE_CHECKOUT_DESTINATION) &&
        absent(through) && absent(nested) && entries(f->parent, 2);
    return RemoveDirectoryW(link) && ok && entries(f->parent, 1);
}

static bool cleanup_tree(const wchar_t *path);

static bool cleanup_entry(const wchar_t *path, const WIN32_FIND_DATAW *entry)
{
    if (!wcscmp(entry->cFileName, L".") || !wcscmp(entry->cFileName, L"..")) return true;
    wchar_t child[1024];
    if (swprintf(child, 1024, L"%ls\\%ls", path, entry->cFileName) < 0) return false;
    if (!(entry->dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) return DeleteFileW(child);
    if (entry->dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) return RemoveDirectoryW(child);
    return cleanup_tree(child);
}

static bool cleanup_tree(const wchar_t *path)
{
    wchar_t glob[1024];
    if (swprintf(glob, 1024, L"%ls\\*", path) < 0) return false;
    WIN32_FIND_DATAW item;
    HANDLE find = FindFirstFileW(glob, &item);
    if (find == INVALID_HANDLE_VALUE)
        return GetLastError() == ERROR_FILE_NOT_FOUND && RemoveDirectoryW(path);
    bool ok = true;
    do {
        ok = cleanup_entry(path, &item) && ok;
    } while (FindNextFileW(find, &item));
    ok = GetLastError() == ERROR_NO_MORE_FILES && ok;
    return FindClose(find) && RemoveDirectoryW(path) && ok;
}

static bool unknown_move(const struct fixture *f, const uint8_t root[32])
{
    char dest[1024];
    snprintf(dest, sizeof(dest), "%s/reconcile", f->parent);
    platform_directory_transaction_move_directory_test_fail_durability_once();
    bool ok = refused(f, root, "reconcile", VCS_PACKAGE_CHECKOUT_OUTCOME_UNKNOWN) &&
        file_matches(dest, "src/first.c", first, sizeof(first)) &&
        entries(f->parent, 2);
    wchar_t wide[32768];
    return platform_windows_wide_path(dest, wide) && cleanup_tree(wide) &&
        ok && entries(f->parent, 1);
}

struct blocked_cleanup {
    const char *parent;
    wchar_t stage[1024], destination[1024];
    HANDLE blocker;
    bool occupied;
};

static void block_staging_cleanup(const char *stage_leaf, void *context)
{
    struct blocked_cleanup *blocked = context;
    wchar_t parent[32768], stage_name[44], file[1024];
    if (!platform_windows_wide_path(blocked->parent, parent) ||
        !MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, stage_leaf, -1,
                             stage_name, 44) ||
        swprintf(blocked->stage, 1024, L"%ls\\%ls", parent, stage_name) < 0 ||
        swprintf(blocked->destination, 1024, L"%ls\\blocked", parent) < 0 ||
        swprintf(file, 1024, L"%ls\\src\\first.c", blocked->stage) < 0)
        return;
    /* Force the move to fail and deny DELETE on a completed staging file. */
    blocked->occupied = CreateDirectoryW(blocked->destination, NULL) != 0;
    blocked->blocker = CreateFileW(file, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                   NULL, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, NULL);
}

static bool blocked_staging_cleanup(const struct fixture *f, const uint8_t root[32])
{
    DWORD before, after;
    if (!GetProcessHandleCount(GetCurrentProcess(), &before)) return false;
    struct blocked_cleanup blocked = {.parent = f->parent, .blocker = INVALID_HANDLE_VALUE};
    char dest[1024];
    snprintf(dest, sizeof(dest), "%s/blocked", f->parent);
    vcs_package_checkout_test_before_move(block_staging_cleanup, &blocked);
    enum vcs_package_checkout_result result = vcs_package_checkout(f->store, root, dest, NULL);
    vcs_package_checkout_test_before_move(NULL, NULL);
    bool staged = blocked.stage[0] && GetFileAttributesW(blocked.stage) != INVALID_FILE_ATTRIBUTES;
    bool released = blocked.blocker != INVALID_HANDLE_VALUE && CloseHandle(blocked.blocker);
    bool removed_stage = staged && cleanup_tree(blocked.stage);
    bool removed_dest = blocked.occupied && RemoveDirectoryW(blocked.destination);
    bool handles = GetProcessHandleCount(GetCurrentProcess(), &after) && before == after;
    bool clean = removed_stage && removed_dest && entries(f->parent, 1);
    printf("blocked staging cleanup: %s, leftovers=%d, handles balanced=%d\n",
           vcs_package_checkout_result_string(result), !clean, handles);
    return result == VCS_PACKAGE_CHECKOUT_OUTCOME_UNKNOWN && released && clean && handles;
}

static bool warm_subsystems(const struct fixture *f, const uint8_t root[32])
{
    char dir[1024], dest[1024];
    snprintf(dir, sizeof(dir), "%s/warm", f->root);
    snprintf(dest, sizeof(dest), "%s/tree", dir);
    if (!platform_private_directory_create(dir)) return false;
    enum vcs_package_checkout_result rc = vcs_package_checkout(f->store, root, dest, NULL);
    wchar_t wide[32768];
    bool cleaned = platform_windows_wide_path(dir, wide) && cleanup_tree(wide);
    return rc == VCS_PACKAGE_CHECKOUT_OK && cleaned;
}

static bool cases(struct fixture *f)
{
    uint8_t root[32];
    snprintf(f->parent, sizeof(f->parent), "%s/publish", f->root);
    if (!platform_private_directory_create(f->parent) ||
        !admit(f->store, "src/first.c", "src/nested/second.c",
               VCS_PACKAGE_MODE_FILE, true, root)) return false;
    if (!warm_subsystems(f, root)) return false;
    if (!positive(f, root)) return false;
    char dest[1024];
    snprintf(dest, sizeof(dest), "%s/tree", f->parent);
    bool occupied = refused(f, root, "tree", VCS_PACKAGE_CHECKOUT_DESTINATION) &&
        refused(f, root, "tree/src/first.c/through", VCS_PACKAGE_CHECKOUT_DESTINATION) &&
        file_matches(dest, "src/first.c", first, sizeof(first)) && entries(f->parent, 1);
    bool names = bad_names(f, root);
    bool reparse = reparse_refused(f, root);
    bool unknown = unknown_move(f, root);
    bool blocked = blocked_staging_cleanup(f, root);
    bool corrupt = broken_chunk(f, root, true);
    bool restored = vcs_package_store_put_chunk(f->store, root, "src/nested/second.c", 0,
                                second, sizeof(second)) == VCS_PACKAGE_STORE_OK;
    bool missing = restored && broken_chunk(f, root, false);
    printf("occupied=%d invalid/colliding names and modes=%d junction=%d "
           "unknown preserved=%d corrupt=%d missing=%d\n",
           occupied, names, reparse, unknown, corrupt, missing);
    return occupied && names && reparse && unknown && blocked && corrupt && missing;
}

int main(void)
{
    struct fixture f = {0};
    if (!fixture_root(&f)) {
        fprintf(stderr, "NTFS fixture setup failed (%lu)\n", (unsigned long)GetLastError());
        return 1;
    }
    chain_params_select(CHAIN_REGTEST);
    f.store = vcs_package_store_open(f.root, 32u * 1024u * 1024u);
    bool ok = f.store && cases(&f);
    vcs_package_store_close(f.store);
    wchar_t wide[32768];
    bool clean = platform_windows_wide_path(f.root, wide) && cleanup_tree(wide);
    printf("temporary directory removed=%d; checkout cases including handle counts passed=%d\n",
           clean, ok);
    return ok && clean ? 0 : 1;
}
