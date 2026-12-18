/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: exercise the real ZVCS repository lifecycle on native NTFS. */
#if defined(_WIN32)
#include "vcs/vcs.h"
#include "vcs/vcs_object.h"

#include "base/hex.h"
#include "base/safe_alloc.h"
#include "platform/windows_path.h"

#include <sqlite3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>
#include <winioctl.h>

#define CHECK(expr) do { if (!(expr)) { \
    fprintf(stderr, "vcs_windows: line %d: %s (Win32=%lu)\n", \
            __LINE__, #expr, (unsigned long)GetLastError()); \
    return false; \
} } while (0)

static const uint8_t zero_id[32];
static const uint8_t generation[32] = {0xa9};
static const struct vcs_snapshot_meta fork_meta = {
    .agent_id = "Windows acceptance",
    .phase = "fork",
    .task_ref = "zcode.fork:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    .generation_sha256 = generation,
    .verdict_status = 9,
};
static const struct vcs_snapshot_meta save_meta = {.phase = "save"};

struct history {
    size_t count;
    struct vcs_commit commits[4];
    uint8_t ids[4][32];
};

struct fixture {
    char scratch[MAX_PATH];
    char root[MAX_PATH];
    char slash_root[MAX_PATH];
    struct vcs_repo *repo;
    struct history history;
    uint8_t first[32];
    uint8_t second[32];
    uint8_t tree[32];
};

static bool path_join(char out[MAX_PATH], const char *root, const char *leaf)
{
    int n = snprintf(out, MAX_PATH, "%s/%s", root, leaf);
    return n > 0 && n < MAX_PATH;
}

static bool write_file(const char *root, const char *leaf, const char *contents)
{
    char path[MAX_PATH];
    CHECK(path_join(path, root, leaf));
    FILE *file = fopen(path, "wb");
    CHECK(file);
    bool ok = fputs(contents, file) >= 0;
    CHECK(fclose(file) == 0 && ok);
    return true;
}

static bool remove_fixture_tree(const char *root)
{
    DWORD attrs = GetFileAttributesA(root);
    if (attrs == INVALID_FILE_ATTRIBUTES) return GetLastError() == ERROR_FILE_NOT_FOUND;
    if (!(attrs & FILE_ATTRIBUTE_DIRECTORY)) {
        if (attrs & FILE_ATTRIBUTE_READONLY)
            (void)SetFileAttributesA(root, FILE_ATTRIBUTE_NORMAL);
        return DeleteFileA(root) != 0;
    }
    if (attrs & FILE_ATTRIBUTE_REPARSE_POINT) return RemoveDirectoryA(root) != 0;
    char path[MAX_PATH];
    CHECK(path_join(path, root, "*"));
    WIN32_FIND_DATAA entry;
    HANDLE find = FindFirstFileA(path, &entry);
    CHECK(find != INVALID_HANDLE_VALUE);
    bool ok = true;
    do {
        if (!strcmp(entry.cFileName, ".") || !strcmp(entry.cFileName, "..")) continue;
        ok = path_join(path, root, entry.cFileName) && remove_fixture_tree(path) && ok;
    } while (FindNextFileA(find, &entry));
    bool finished = GetLastError() == ERROR_NO_MORE_FILES;
    return FindClose(find) && finished && ok && RemoveDirectoryA(root);
}

/* NTFS junctions require no symlink privilege. Mount-point offsets count bytes
 * from the start of the path buffer, and the names are NUL-terminated. */
static bool make_junction(const char *path, const char *target)
{
    wchar_t link[32768], absolute[MAX_PATH];
    CHECK(platform_windows_wide_path(path, link));
    CHECK(MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, target, -1,
                              absolute, MAX_PATH) > 0);
    for (wchar_t *p = absolute; *p; ++p)
        if (*p == L'/') *p = L'\\';
    CHECK(CreateDirectoryW(link, NULL));
    HANDLE h = CreateFileW(link, GENERIC_WRITE, 0, NULL, OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, NULL);
    CHECK(h != INVALID_HANDLE_VALUE);
    struct {
        DWORD tag;
        USHORT length, reserved;
        USHORT substitute_offset, substitute_length, print_offset, print_length;
        wchar_t names[2 * MAX_PATH + 4];
    } data = {.tag = IO_REPARSE_TAG_MOUNT_POINT};
    size_t count = wcslen(absolute);
    wmemcpy(data.names, L"\\??\\", 4);
    wmemcpy(data.names + 4, absolute, count + 1);
    wmemcpy(data.names + count + 5, absolute, count + 1);
    data.substitute_length = (USHORT)((count + 4) * sizeof(wchar_t));
    data.print_offset = data.substitute_length + sizeof(wchar_t);
    data.print_length = (USHORT)(count * sizeof(wchar_t));
    data.length = 8 + data.print_offset + data.print_length + sizeof(wchar_t);
    DWORD transferred;
    bool ok = DeviceIoControl(h, FSCTL_SET_REPARSE_POINT, &data,
        (DWORD)data.length + 8, NULL, 0, &transferred, NULL) != 0;
    CHECK(CloseHandle(h) && ok);
    return true;
}

static bool fixture_init(struct fixture *f)
{
    char temp[MAX_PATH], volume[MAX_PATH], filesystem[32];
    DWORD n = GetTempPathA(MAX_PATH, temp);
    CHECK(n > 0 && n < MAX_PATH);
    CHECK(GetVolumePathNameA(temp, volume, MAX_PATH));
    CHECK(GetVolumeInformationA(volume, NULL, 0, NULL, NULL, NULL,
                                filesystem, sizeof(filesystem)));
    CHECK(strcmp(filesystem, "NTFS") == 0);
    CHECK(GetTempFileNameA(temp, "zvc", 0, f->scratch));
    CHECK(DeleteFileA(f->scratch) && CreateDirectoryA(f->scratch, NULL));
    CHECK(path_join(f->root, f->scratch, "workspace"));
    for (char *p = f->root; *p; ++p)
        if (*p == '/') *p = '\\';
    memcpy(f->slash_root, f->root, strlen(f->root) + 1);
    for (char *p = f->slash_root; *p; ++p)
        if (*p == '\\') *p = '/';
    printf("filesystem: %s\n", filesystem);
    return true;
}

static void close_repo(struct fixture *f)
{
    vcs_close(f->repo);
    f->repo = NULL;
}

static bool collect_commit(const struct vcs_commit *c, const uint8_t id[32], void *user)
{
    struct history *history = user;
    size_t i = history->count++;
    if (i >= 4) return false;
    history->commits[i] = *c;
    memcpy(history->ids[i], id, 32);
    return true;
}

static bool read_history(struct fixture *f, size_t count)
{
    memset(&f->history, 0, sizeof(f->history));
    CHECK(vcs_log(f->repo, 0, collect_commit, &f->history) == VCS_OK);
    CHECK(f->history.count == count);
    return true;
}

static bool blob_matches(const char *root, const struct vcs_entry *entry,
                         const char *content, uint32_t mode)
{
    uint8_t *bytes = NULL;
    size_t len = 0;
    size_t expected = strlen(content);
    bool ok = vcs_object_get(root, entry->blob, VCS_TAG_BLOB, &bytes, &len) == 0 &&
              len == expected && entry->size == expected && entry->mode == mode &&
              memcmp(bytes, content, len) == 0;
    free(bytes);
    return ok;
}

static bool first_tree(struct fixture *f)
{
    struct vcs_manifest m = {0};
    CHECK(vcs_tree_load(f->root, f->tree, &m));
    bool ok = m.count == 1 && strcmp(m.entries[0].path, "guarded.txt") == 0 &&
        blob_matches(f->root, &m.entries[0], "first\r\n", 0100600);
    vcs_manifest_free(&m);
    CHECK(ok);
    return true;
}

static bool first_snapshot(struct fixture *f)
{
    enum vcs_read_result result = VCS_READ_ERROR;
    CHECK(!vcs_open_readonly_result(f->root, &result));
    CHECK(result == VCS_READ_ABSENT);
    CHECK(GetFileAttributesA(f->root) == INVALID_FILE_ATTRIBUTES);
    CHECK(CreateDirectoryA(f->root, NULL));
    CHECK(write_file(f->root, "guarded.txt", "first\r\n"));
    f->repo = vcs_open(f->root);
    CHECK(f->repo);
    CHECK(write_file(f->root, ".zvcs/sealed_paths", "guarded.txt\r\n"));
    CHECK(vcs_snapshot(f->repo, &fork_meta, f->first) == VCS_OK);
    CHECK(memcmp(f->first, zero_id, 32) != 0);
    close_repo(f);

    f->repo = vcs_open_readonly_result(f->slash_root, &result);
    CHECK(f->repo && result == VCS_READ_OK && !vcs_repo_index(f->repo));
    CHECK(read_history(f, 1));
    const struct vcs_commit *c = &f->history.commits[0];
    CHECK(strcmp(c->phase, fork_meta.phase) == 0);
    CHECK(strcmp(c->agent_id, fork_meta.agent_id) == 0);
    CHECK(strcmp(c->task_ref, fork_meta.task_ref) == 0);
    CHECK(!memcmp(c->parent, zero_id, 32));
    CHECK(!memcmp(f->history.ids[0], f->first, 32));
    memcpy(f->tree, c->tree_hash, 32);
    CHECK(first_tree(f));
    close_repo(f);
    puts("readonly ABSENT/OK; commit metadata and verified manifest/blob: PASS");
    return true;
}

static bool verify_refs(struct fixture *f, const uint8_t id[32],
                        const uint8_t sealset[32])
{
    struct vcs_index *idx = vcs_repo_index(f->repo);
    uint8_t hash[32];
    bool found;
    CHECK(vcs_index_ref_get(idx, "HEAD", hash, &found) && found);
    CHECK(!memcmp(hash, id, 32));
    CHECK(vcs_index_seal_pin_get(idx, hash, &found) && found);
    CHECK(!memcmp(hash, sealset, 32));
    return true;
}

static bool verify_anchor(const struct fixture *f)
{
    char path[MAX_PATH], commit[65], gen[65], query[256];
    CHECK(path_join(path, f->root, ".zvcs/index.kv"));
    zcl_hex_encode(f->first, 32, commit);
    zcl_hex_encode(generation, 32, gen);
    int n = snprintf(query, sizeof(query),
        "SELECT 1 FROM anchor WHERE commit_id=x'%s' AND generation_sha256=x'%s' AND verdict_status=9",
        commit, gen);
    CHECK(n > 0 && (size_t)n < sizeof(query));
    sqlite3 *db = NULL;
    sqlite3_stmt *stmt = NULL;
    bool ok = sqlite3_open_v2(path, &db, SQLITE_OPEN_READONLY, NULL) == SQLITE_OK &&
        sqlite3_prepare_v2(db, query, -1, &stmt, NULL) == SQLITE_OK &&
        sqlite3_step(stmt) == SQLITE_ROW; // raw-sql-ok:windows-acceptance-anchor-readback
    sqlite3_finalize(stmt);
    CHECK(sqlite3_close(db) == SQLITE_OK && ok);
    return true;
}

static bool second_tree(struct fixture *f)
{
    struct vcs_manifest m = {0};
    CHECK(vcs_tree_load(f->root, f->history.commits[0].tree_hash, &m));
    bool ok = m.count == 2 && strcmp(m.entries[0].path, "added.txt") == 0 &&
        blob_matches(f->root, &m.entries[0], "new file", 0100400) &&
        strcmp(m.entries[1].path, "guarded.txt") == 0 &&
        blob_matches(f->root, &m.entries[1], "first\r\n", 0100600);
    vcs_manifest_free(&m);
    CHECK(ok);
    return true;
}

static bool second_snapshot(struct fixture *f)
{
    char outside[MAX_PATH], link[MAX_PATH], added[MAX_PATH];
    CHECK(verify_anchor(f));
    CHECK(path_join(outside, f->scratch, "outside"));
    CHECK(CreateDirectoryA(outside, NULL));
    CHECK(write_file(outside, "secret.txt", "outside the workspace"));
    CHECK(path_join(link, f->root, "junction"));
    CHECK(make_junction(link, outside));
    uint8_t captured[32];
    CHECK(vcs_tree_capture_path(f->slash_root, captured) == VCS_OK);
    CHECK(!memcmp(captured, f->tree, 32));
    CHECK(write_file(f->root, "added.txt", "new file"));
    CHECK(path_join(added, f->root, "added.txt"));
    CHECK(SetFileAttributesA(added, FILE_ATTRIBUTE_READONLY));

    f->repo = vcs_open(f->slash_root);
    CHECK(f->repo);
    CHECK(vcs_snapshot(f->repo, &save_meta, f->second) == VCS_OK);
    CHECK(read_history(f, 2));
    CHECK(!memcmp(f->history.ids[0], f->second, 32));
    CHECK(!memcmp(f->history.ids[1], f->first, 32));
    CHECK(!memcmp(f->history.commits[0].parent, f->first, 32));
    CHECK(memcmp(f->history.commits[0].tree_hash, f->tree, 32) != 0);
    CHECK(second_tree(f));
    CHECK(verify_refs(f, f->second, f->history.commits[0].sealset_hash));
    close_repo(f);
    puts("two commits newest-first; parent, HEAD, anchor, seal pin and junction exclusion: PASS");
    return true;
}

static bool repeat_snapshot(struct fixture *f)
{
    uint8_t tree[32], id[32];
    memcpy(tree, f->history.commits[0].tree_hash, 32);
    f->repo = vcs_open(f->root);
    CHECK(f->repo);
    CHECK(vcs_snapshot(f->repo, &save_meta, id) == VCS_OK);
    close_repo(f);
    f->repo = vcs_open_readonly(f->slash_root);
    CHECK(f->repo);
    CHECK(read_history(f, 3));
    CHECK(!memcmp(f->history.commits[0].tree_hash, tree, 32));
    CHECK(!memcmp(f->history.commits[0].parent, f->second, 32));
    CHECK(!memcmp(f->history.ids[0], id, 32));
    close_repo(f);
    char hex[65];
    zcl_hex_encode(tree, 32, hex);
    printf("unchanged NTFS modes and bytes reproduce tree: %s\n", hex);
    return true;
}

static bool refusals(struct fixture *f)
{
    f->repo = vcs_open(f->root);
    CHECK(f->repo);
    uint8_t out[32];
    memset(out, 0xff, sizeof(out));
    size_t changes = 99;
    CHECK(vcs_status(f->repo, NULL, NULL, &changes) == VCS_REFUSED && changes == 0);
    CHECK(vcs_revert(f->repo, f->first, NULL, out) == VCS_REFUSED);
    CHECK(!memcmp(out, zero_id, 32));
    CHECK(write_file(f->root, "guarded.txt", "tampered seal"));
    memset(out, 0xff, sizeof(out));
    CHECK(vcs_snapshot(f->repo, &save_meta, out) == VCS_REFUSED);
    CHECK(!memcmp(out, zero_id, 32));
    CHECK(read_history(f, 3));
    CHECK(verify_refs(f, f->history.ids[0], f->history.commits[0].sealset_hash));
    close_repo(f);
    puts("seal tamper, status and revert refused; outputs cleared: PASS");
    return true;
}

static bool object_leaf(const uint8_t id[32], char leaf[MAX_PATH])
{
    char hex[65];
    zcl_hex_encode(id, 32, hex);
    int n = snprintf(leaf, MAX_PATH, ".zvcs/objects/%.2s/%s", hex, hex + 2);
    return n > 0 && n < MAX_PATH;
}

static bool corrupt_manifest(struct fixture *f)
{
    char leaf[MAX_PATH];
    CHECK(object_leaf(f->tree, leaf));
    CHECK(write_file(f->root, leaf, "invalid manifest object"));
    struct vcs_manifest m = {0};
    bool loaded = vcs_tree_load(f->root, f->tree, &m);
    bool empty = !m.count && !m.entries;
    vcs_manifest_free(&m);
    CHECK(!loaded && empty);
    puts("corrupt addressed manifest rejected: PASS");
    return true;
}

static bool corrupt_history(struct fixture *f)
{
    char path[MAX_PATH];
    CHECK(path_join(path, f->root, ".zvcs/commits.log"));
    FILE *file = fopen(path, "ab");
    CHECK(file);
    bool wrote = fputc('x', file) == 'x';
    CHECK(fclose(file) == 0 && wrote);
    enum vcs_read_result read = VCS_READ_OK;
    f->repo = vcs_open_readonly_result(f->root, &read);
    CHECK(!f->repo && read == VCS_READ_ERROR);
    puts("torn history returns readonly ERROR: PASS");
    return true;
}

static bool directory_empty(const char *root, const char *pattern)
{
    char path[MAX_PATH];
    CHECK(path_join(path, root, pattern));
    WIN32_FIND_DATAA entry;
    HANDLE find = FindFirstFileA(path, &entry);
    CHECK(find != INVALID_HANDLE_VALUE);
    bool empty = true;
    do {
        if (strcmp(entry.cFileName, ".") && strcmp(entry.cFileName, ".."))
            empty = false;
    } while (FindNextFileA(find, &entry));
    bool finished = GetLastError() == ERROR_NO_MORE_FILES;
    CHECK(FindClose(find) && finished && empty);
    return true;
}

static bool staging_empty(const struct fixture *f)
{
    CHECK(directory_empty(f->root, ".zvcs/objects/tmp/*"));
    puts("CAS staging leftovers: 0");
    return true;
}

static bool blob_read_refused(const char *root, const uint8_t id[32], bool readonly)
{
    uint8_t *bytes = NULL;
    size_t len = SIZE_MAX;
    int result = readonly
        ? vcs_object_get_readonly_bounded(root, id, VCS_TAG_BLOB, 1024, &bytes, &len)
        : vcs_object_get(root, id, VCS_TAG_BLOB, &bytes, &len);
    bool refused = result == -1 && !bytes && len == 0;
    free(bytes);
    CHECK(refused);
    return true;
}

static bool linked_shard_refused(const struct fixture *f)
{
    static const uint8_t content[] = "valid blob behind an NTFS junction";
    uint8_t id[32], dedup[32];
    char leaf[MAX_PATH], shard[MAX_PATH], outside[MAX_PATH];
    CHECK(vcs_object_put(f->root, content, sizeof(content), VCS_TAG_BLOB, id));
    CHECK(vcs_object_has(f->root, id));
    CHECK(object_leaf(id, leaf));
    *strrchr(leaf, '/') = '\0';
    CHECK(path_join(shard, f->root, leaf));
    CHECK(path_join(outside, f->scratch, "outside-shard"));
    CHECK(MoveFileA(shard, outside));
    CHECK(make_junction(shard, outside));
    CHECK(blob_read_refused(f->root, id, false));
    CHECK(blob_read_refused(f->root, id, true));
    CHECK(!vcs_object_has(f->root, id));
    CHECK(!vcs_object_put(f->root, content, sizeof(content), VCS_TAG_BLOB, dedup));
    CHECK(!memcmp(id, dedup, sizeof(id)));
    CHECK(RemoveDirectoryA(shard) && MoveFileA(outside, shard));
    CHECK(vcs_object_put(f->root, content, sizeof(content), VCS_TAG_BLOB, dedup));
    puts("NTFS shard junction refused on read, has and dedup: PASS");
    return true;
}

static bool linked_tmp_refused(struct fixture *f)
{
    static const uint8_t content[] = "new content requiring a staging file";
    char tmp[MAX_PATH], outside[MAX_PATH], source[MAX_PATH];
    CHECK(path_join(tmp, f->root, ".zvcs/objects/tmp"));
    CHECK(path_join(outside, f->scratch, "outside-tmp"));
    CHECK(path_join(source, f->root, "staging-junction.txt"));
    CHECK(CreateDirectoryA(outside, NULL));
    f->repo = vcs_open(f->root);
    CHECK(f->repo);
    CHECK(RemoveDirectoryA(tmp) && make_junction(tmp, outside));
    uint8_t id[32];
    CHECK(!vcs_object_put(f->root, content, sizeof(content), VCS_TAG_BLOB, id));
    CHECK(!vcs_object_has(f->root, id));
    CHECK(write_file(f->root, "staging-junction.txt", (const char *)content));
    CHECK(vcs_snapshot(f->repo, &save_meta, id) != VCS_OK);
    CHECK(!memcmp(id, zero_id, sizeof(id)));
    CHECK(directory_empty(outside, "*"));
    close_repo(f);
    CHECK(RemoveDirectoryA(tmp) && DeleteFileA(source));
    CHECK(vcs_object_store_init(f->root));
    puts("NTFS tmp junction refused on object write and snapshot: PASS");
    return true;
}

static bool corrupt_blob(const struct fixture *f)
{
    static const uint8_t content[] = "valid blob before corruption";
    char leaf[MAX_PATH];
    uint8_t id[32];
    CHECK(vcs_object_put(f->root, content, sizeof(content) - 1, VCS_TAG_BLOB, id));
    CHECK(object_leaf(id, leaf));
    CHECK(write_file(f->root, leaf, "Valid blob before corruption"));
    CHECK(blob_read_refused(f->root, id, false));
    CHECK(blob_read_refused(f->root, id, true));
    puts("same-size corrupt blob rejected by both verified readers: PASS");
    return true;
}

static bool readonly_busy(struct fixture *f)
{
    f->repo = vcs_open(f->root);
    CHECK(f->repo);
    enum vcs_read_result result;
    struct vcs_repo *reader = vcs_open_readonly_result(f->root, &result);
    bool busy = !reader && result == VCS_READ_BUSY;
    vcs_close(reader);
    close_repo(f);
    CHECK(busy);
    f->repo = vcs_open_readonly_result(f->root, &result);
    CHECK(f->repo && result == VCS_READ_OK);
    close_repo(f);
    puts("real commit-log writer lock returns readonly BUSY, then OK: PASS");
    return true;
}

static bool staging_failure_case(const struct fixture *f, const char *fault_label)
{
    static const uint8_t content[] = "unique object for staging cleanup";
    DWORD before, after;
    CHECK(GetProcessHandleCount(GetCurrentProcess(), &before));
    uint8_t id[32];
    zcl_alloc_fault_fail_next(fault_label);
    bool stored = vcs_object_put(f->root, content, sizeof(content), VCS_TAG_BLOB, id);
    bool injected = zcl_alloc_fault_armed_label() == NULL;
    zcl_alloc_fault_clear();
    CHECK(!stored && injected && !vcs_object_has(f->root, id));
    CHECK(directory_empty(f->root, ".zvcs/objects/tmp/*"));
    CHECK(GetProcessHandleCount(GetCurrentProcess(), &after) && before == after);
    return true;
}

static bool staging_failure_cleanup(const struct fixture *f)
{
    static const uint8_t content[] = "unique object for staging cleanup";
    uint8_t id[32];
    CHECK(staging_failure_case(f, "vcs_object_staged_identity"));
    CHECK(staging_failure_case(f, "private_file_publish"));
    CHECK(vcs_object_put(f->root, content, sizeof(content), VCS_TAG_BLOB, id));
    puts("post-create identity and publish staging failures leave zero files and handle delta 0: PASS");
    return true;
}

static bool linked_storage_refused(const struct fixture *f)
{
    char root[MAX_PATH], link[MAX_PATH], target[MAX_PATH];
    CHECK(path_join(root, f->scratch, "linked-store"));
    CHECK(path_join(link, root, ".zvcs"));
    CHECK(path_join(target, f->root, ".zvcs"));
    CHECK(CreateDirectoryA(root, NULL));
    CHECK(make_junction(link, target));
    enum vcs_read_result result = VCS_READ_OK;
    struct vcs_repo *read = vcs_open_readonly_result(root, &result);
    struct vcs_repo *write = vcs_open(root);
    bool refused = !read && !write && result == VCS_READ_ERROR;
    vcs_close(read);
    vcs_close(write);
    CHECK(refused);
    puts("junction in repository storage path refused: PASS");
    return true;
}

/* First use initializes process-wide Windows security, threading and SQLite
 * infrastructure. Prime it on a throwaway repo and measure a fresh lifecycle. */
static bool warm_up(const struct fixture *f)
{
    char root[MAX_PATH];
    CHECK(path_join(root, f->scratch, "warmup"));
    CHECK(CreateDirectoryA(root, NULL));
    CHECK(write_file(root, "prime.txt", "prime"));
    struct vcs_repo *repo = vcs_open(root);
    uint8_t id[32];
    bool snapshot = repo && vcs_snapshot(repo, &save_meta, id) == VCS_OK;
    vcs_close(repo);
    CHECK(remove_fixture_tree(root) && snapshot);
    return true;
}

static bool exercise_lifecycle(struct fixture *f)
{
    return first_snapshot(f) && second_snapshot(f) && repeat_snapshot(f) &&
           readonly_busy(f) && linked_shard_refused(f) && linked_tmp_refused(f) &&
           staging_failure_cleanup(f) && corrupt_blob(f) &&
           refusals(f) && corrupt_manifest(f) && corrupt_history(f) &&
           linked_storage_refused(f) && staging_empty(f);
}

int main(void)
{
    DWORD before = 0, after = 0;
    struct fixture f = {0};
    bool ok = fixture_init(&f) && warm_up(&f) &&
        GetProcessHandleCount(GetCurrentProcess(), &before) && exercise_lifecycle(&f);
    close_repo(&f);
    bool removed = !f.scratch[0] || remove_fixture_tree(f.scratch);
    bool counted = GetProcessHandleCount(GetCurrentProcess(), &after) != 0;
    printf("process handles: before=%lu after=%lu; temp fixture removed: %s\n",
           (unsigned long)before, (unsigned long)after, removed ? "yes" : "no");
    if (!ok || !removed || !counted || before != after) return 1;
    puts("vcs_windows: PASS");
    return 0;
}
#else
typedef int vcs_windows_acceptance_requires_windows;
#endif
