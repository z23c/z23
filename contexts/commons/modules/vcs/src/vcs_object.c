/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * vcs_object — implementation. See vcs/vcs_object.h.
 *
 * Layout: <repo_root>/.zvcs/objects/<hh>/<the-other-62-hex>, where the full
 * 64-hex string is the object id. For blobs and commits the id is
 * SHA3-256(tag || content) and reads recompute + verify it. Manifests are
 * addressed by their structural tree_hash (see vcs_manifest_tree_hash) rather
 * than the raw-byte hash, so they use the *_addressed / *_load_raw helpers and
 * the manifest layer re-derives + verifies the tree_hash on read (still
 * recompute-never-trust, just against the structural commitment).
 *
 * A put writes to objects/tmp/.<pid>.<seq> then fsyncs and renames into place,
 * so a reader never observes a half-written object; an existence check up front
 * skips re-writing an object that is already present (content-addressed => same
 * name means same bytes). */

#include "vcs/vcs_object.h"

#include "vcs_priv.h"

#include "platform/time_compat.h"
#include "platform/directory_compat.h"
#include "platform/file_metadata.h"
#include "platform/os_proc.h"
#include "platform/positioned_file.h"
#include "platform/private_directory.h"
#include "platform/private_file.h"
#include "util/log_macros.h"
#include "util/safe_alloc.h"

#include <errno.h>
#include <fcntl.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>
#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#endif

#define VCS_OBJECT_PATH_MAX 4096
/* Defensive cap on a single object read into RAM (256 MiB), mirroring the
 * event log's payload ceiling. A larger file is treated as corruption. */
#define VCS_OBJECT_MAX_BYTES ((size_t)(256u * 1024u * 1024u))

/* Build "<repo_root>/.zvcs/<suffix>" into out. suffix "" => the .zvcs dir. */
static bool zvcs_path(const char *repo_root, const char *suffix,
                      char *out, size_t cap)
{
    int n;
    if (suffix && suffix[0])
        n = snprintf(out, cap, "%s/.zvcs/%s", repo_root, suffix);
    else
        n = snprintf(out, cap, "%s/.zvcs", repo_root);
    return n > 0 && (size_t)n < cap;
}

static bool ensure_dir(const char *path)
{
    if (platform_private_directory_ensure(path))
        return true;
#if !defined(_WIN32)
    /* Existing public code repositories may be world-readable. Preserve that
     * compatibility only when the directory is real, owner-controlled, and
     * not writable by group or other users. New stores remain mode 0700. */
    struct stat st;
    return lstat(path, &st) == 0 && S_ISDIR(st.st_mode) &&
           !S_ISLNK(st.st_mode) && st.st_uid == geteuid() &&
           (st.st_mode & 0022) == 0;
#else
    return false;
#endif
}

/* Persist the directory entries created by store_init, deepest first.
 * Existing directories also need the barrier after a prior failed attempt. */
static bool store_parents_flush(const char *repo_root)
{
    static const char *const parents[] = {"objects", ""};
    char path[VCS_OBJECT_PATH_MAX];
    for (size_t i = 0; i < sizeof(parents) / sizeof(parents[0]); i++) {
        if (!zvcs_path(repo_root, parents[i], path, sizeof(path)) ||
            !platform_private_parent_flush(path))
            LOG_FAIL("vcs", "object store parent barrier failed");
    }
    if (!platform_private_parent_flush(repo_root))
        LOG_FAIL("vcs", "repository parent barrier failed");
    return true;
}

bool vcs_object_store_init(const char *repo_root)
{
    if (!repo_root || !repo_root[0])
        LOG_FAIL("vcs", "null repo_root");
    char path[VCS_OBJECT_PATH_MAX];
    if (!zvcs_path(repo_root, "", path, sizeof(path)))
        LOG_FAIL("vcs", "The repository path is too long to set up package storage. Choose a shorter path: %s", repo_root);
    if (!ensure_dir(path))
        LOG_FAIL("vcs", "Could not prepare the repository storage directory. Check directory permissions and available disk space (%s): %s", path, strerror(errno));
    if (!zvcs_path(repo_root, "objects", path, sizeof(path)) || !ensure_dir(path))
        LOG_FAIL("vcs", "Could not prepare package object storage. Check the repository path length, directory permissions and available disk space: %s", strerror(errno));
    if (!zvcs_path(repo_root, "objects/tmp", path, sizeof(path)) || !ensure_dir(path))
        LOG_FAIL("vcs", "Could not prepare temporary package storage. Check the repository path length, directory permissions and available disk space: %s", strerror(errno));
    return store_parents_flush(repo_root);
}

bool vcs_object_store_initialized(const char *repo_root)
{
    if (!repo_root || !repo_root[0])
        return false;
    static const char *const suffixes[] = {"", "objects", "objects/tmp"};
    for (size_t i = 0; i < sizeof(suffixes) / sizeof(suffixes[0]); i++) {
        char path[VCS_OBJECT_PATH_MAX];
        if (!zvcs_path(repo_root, suffixes[i], path, sizeof(path)) ||
            platform_directory_probe_real(path) != PLATFORM_DIRECTORY_PROBE_OK)
            return false;
    }
    return true;
}

/* objects/<hh>/<62hex> for a 32-byte address. */
static bool object_path(const char *repo_root, const uint8_t addr[32],
                        char *out, size_t cap)
{
    char hex[65];
    zcl_hex_encode(addr, 32, hex);
    char suffix[80];
    int n = snprintf(suffix, sizeof(suffix), "objects/%c%c/%s",
                     hex[0], hex[1], hex + 2);
    if (n <= 0 || (size_t)n >= sizeof(suffix))
        return false;
    return zvcs_path(repo_root, suffix, out, cap);
}

bool vcs_object_has(const char *repo_root, const uint8_t hash[32])
{
    if (!repo_root || !hash)
        return false;
    char path[VCS_OBJECT_PATH_MAX];
    if (!object_path(repo_root, hash, path, sizeof(path)))
        return false;
    struct platform_file_metadata metadata;
    return platform_file_metadata_read(path, &metadata) ==
           PLATFORM_FILE_METADATA_OK;
}

/* A completed file may survive a failed directory barrier. Repeat both
 * namespace barriers on dedup, rather than accepting existence as durability. */
static bool object_parents_flush(const char *repo_root, const uint8_t addr[32])
{
    char path[VCS_OBJECT_PATH_MAX];
    if (!object_path(repo_root, addr, path, sizeof(path)))
        LOG_FAIL("vcs", "object barrier path too long");
    char *leaf = strrchr(path, '/');
    if (!leaf) LOG_FAIL("vcs", "object barrier parent missing");
    *leaf = 0;
    if (!platform_private_parent_flush(path) ||
        !zvcs_path(repo_root, "objects", path, sizeof(path)) ||
        !platform_private_parent_flush(path))
        LOG_FAIL("vcs", "object namespace barrier failed");
    return true;
}

static bool object_final_identity(
    const char *final, struct platform_positioned_file_snapshot *identity)
{
#if !defined(_WIN32)
    struct stat final_st;
    if (lstat(final, &final_st) != 0 || !S_ISREG(final_st.st_mode) ||
        final_st.st_nlink != 2 || final_st.st_uid != geteuid())
        return false;
#endif
    struct platform_positioned_file canonical;
    platform_positioned_file_init(&canonical);
    bool have_id = platform_positioned_file_open(&canonical, final) &&
                   platform_positioned_file_snapshot(&canonical, identity);
    platform_positioned_file_close(&canonical);
    return have_id;
}

static bool object_legacy_alias_find(
    const char *tmpdir, const struct platform_positioned_file_snapshot *id,
    char match[VCS_OBJECT_PATH_MAX])
{
    struct platform_directory_list files = {0};
    if (!platform_directory_list_regular_sorted(tmpdir, &files))
        return false;
    size_t matches = 0;
    for (size_t i = 0; i < files.count; i++) {
        const struct platform_directory_entry *entry = &files.entries[i];
        if (strncmp(entry->name, ".put.", 5) != 0 ||
            !entry->snapshot_valid ||
            entry->volume != id->volume ||
            entry->file_low != id->file_low ||
            entry->file_high != id->file_high)
            continue;
        char path[VCS_OBJECT_PATH_MAX];
        int n = snprintf(path, sizeof(path), "%s/%s", tmpdir,
                         entry->name);
        if (n <= 0 || (size_t)n >= sizeof(path)) { matches = 2; break; }
        matches++;
        if (matches == 1) memcpy(match, path, (size_t)n + 1);
    }
    platform_directory_list_free(&files);
    return matches == 1;
}

/* Older publishers linked the staged inode into its final CAS name before
 * removing the staging name. A crash in that interval leaves nlink==2 and a
 * writable alias. Retire only the one exact alias in our private tmp pool;
 * any other link shape remains a refusal. Higher layers still verify the
 * object's content root after this namespace repair. */
static bool object_recover_legacy_alias(const char *repo_root,
                                         const char *final)
{
    struct platform_file_metadata metadata;
    if (platform_file_metadata_read(final, &metadata) !=
        PLATFORM_FILE_METADATA_OK)
        return false;
    if (metadata.links == 1) return true;
    if (metadata.links != 2) return false;
    struct platform_positioned_file_snapshot final_id;
    if (!object_final_identity(final, &final_id)) return false;
    char tmpdir[VCS_OBJECT_PATH_MAX], match[VCS_OBJECT_PATH_MAX] = {0};
    if (!zvcs_path(repo_root, "objects/tmp", tmpdir, sizeof(tmpdir)) ||
        !object_legacy_alias_find(tmpdir, &final_id, match))
        return false;
    struct platform_private_file alias;
    platform_private_file_init(&alias);
    struct platform_private_file_identity identity = {
        .volume = final_id.volume, .file = final_id.file_low};
    bool retired = platform_private_file_open_locked(match, &alias) &&
        platform_private_file_retire_if_identity(&alias, match, &identity);
    platform_private_file_close(&alias);
    return retired && platform_private_parent_flush(tmpdir) &&
        platform_file_metadata_read(final, &metadata) ==
            PLATFORM_FILE_METADATA_OK && metadata.links == 1;
}

static bool object_content_equal(const char *path, const uint8_t *content,
                                  size_t len)
{
    struct platform_positioned_file file;
    struct platform_positioned_file_snapshot before, after;
    platform_positioned_file_init(&file);
    bool ok = platform_positioned_file_open(&file, path) &&
              platform_positioned_file_snapshot(&file, &before) &&
              before.size == len;
    uint8_t chunk[4096];
    for (size_t offset = 0; ok && offset < len;) {
        size_t take = len - offset < sizeof(chunk)
            ? len - offset : sizeof(chunk);
        ok = platform_positioned_file_read(&file, chunk, take, offset) ==
                 (int64_t)take && memcmp(chunk, content + offset, take) == 0;
        offset += take;
    }
    ok = ok && platform_positioned_file_snapshot(&file, &after) &&
         platform_positioned_file_snapshot_equal(&before, &after);
    platform_positioned_file_close(&file);
    return ok;
}

static bool object_stage_publish(
    const char *repo_root, const char *tmp, const char *final,
    const uint8_t *content, size_t len, bool replace,
    struct platform_private_file *staged,
    const struct platform_private_file_identity *staged_identity)
{
    bool ok = (len == 0 ||
               platform_private_file_write_at(staged, content, len, 0)) &&
              platform_private_file_truncate(staged, len);
    /* Both publication primitives flush the staged file before renaming it. */
    if (ok && replace)
        ok = platform_private_file_replace(staged, tmp, final);
    bool already_exists = false;
    if (ok && !replace)
        ok = platform_private_file_publish_no_clobber(
            staged, tmp, final, &already_exists);
    if (ok && already_exists)
        ok = object_recover_legacy_alias(repo_root, final) &&
             object_content_equal(final, content, len);
    if (already_exists) {
        bool retired = platform_private_file_retire_if_identity(
            staged, tmp, staged_identity);
        ok = ok && retired;
    } else if (!ok) {
        (void)platform_private_file_retire_if_identity(
            staged, tmp, staged_identity);
    }
    platform_private_file_close(staged);
    return ok;
}

/* Dedup fast path applies only to a no-replace put whose object is already
 * present on disk. */
static bool object_dedup_eligible(bool replace, const char *final)
{
    struct platform_file_metadata metadata;
    return !replace && platform_file_metadata_read(final, &metadata) ==
                           PLATFORM_FILE_METADATA_OK;
}

/* True when the already-present object's link shape is clean (or repaired)
 * and its bytes match content. */
static bool object_existing_matches(const char *repo_root, const char *final,
                                    const uint8_t *content, size_t len)
{
    return object_recover_legacy_alias(repo_root, final) &&
           object_content_equal(final, content, len);
}

/* Build the "objects/<hh>" shard suffix from addr's first hex pair. */
static bool object_shard_suffix(const uint8_t addr[32], char *shard,
                                size_t cap)
{
    char hex[65];
    zcl_hex_encode(addr, 32, hex);
    int sn = snprintf(shard, cap, "objects/%c%c", hex[0], hex[1]);
    return sn > 0 && (size_t)sn < cap;
}

/* Resolve the shard suffix to its full path and make sure it exists. */
static bool object_shard_dir(const char *repo_root, const char *shard,
                             char *sharddir, size_t cap)
{
    return zvcs_path(repo_root, shard, sharddir, cap) && ensure_dir(sharddir);
}

/* Build the unique staging suffix "objects/tmp/.put.<pid>.<seq>.<mono_ns>";
 * each call consumes the next sequence number. */
static bool object_tmp_suffix(char *out, size_t cap)
{
    static _Atomic uint64_t g_seq = 0;
    uint64_t seq = atomic_fetch_add(&g_seq, 1);
    int64_t mono_ns = platform_time_monotonic_us();
    int tn = snprintf(out, cap, "objects/tmp/.put.%llu.%llu.%lld",
                      (unsigned long long)os_proc_current_pid(),
                      (unsigned long long)seq, (long long)mono_ns);
    return tn > 0 && (size_t)tn < cap;
}

/* Create the staged tmp file and capture the identity retirement compares
 * against. */
static bool object_staged_file_create(
    const char *tmp, struct platform_private_file *staged,
    struct platform_private_file_identity *identity)
{
    platform_private_file_init(staged);
    return platform_private_file_create(tmp, staged) &&
           platform_private_file_identity(staged, identity);
}

/* After a successful publish, repeat the tmp directory barrier and the
 * object namespace barrier so a prior failed barrier cannot leave the
 * rename un-durable. */
static bool object_publish_barriers(const char *repo_root,
                                    const uint8_t addr[32], bool ok)
{
    char tmpdir[VCS_OBJECT_PATH_MAX];
    if (ok && (!zvcs_path(repo_root, "objects/tmp", tmpdir,
                          sizeof(tmpdir)) ||
               !platform_private_parent_flush(tmpdir)))
        ok = false;
    if (ok) ok = object_parents_flush(repo_root, addr);
    return ok;
}

/* Write content[0..len) into the object addressed by addr, atomically and
 * idempotently. Shared by the content-addressed put and the manifest's
 * structural-address put. */
static bool object_write_mode(const char *repo_root, const uint8_t addr[32],
                              const uint8_t *content, size_t len,
                              bool replace)
{
    char final[VCS_OBJECT_PATH_MAX];
    if (!object_path(repo_root, addr, final, sizeof(final)))
        LOG_FAIL("vcs", "object path too long");
    if (object_dedup_eligible(replace, final)) {
        if (!object_existing_matches(repo_root, final, content, len))
            LOG_FAIL("vcs", "existing object differs or has unexplained link");
        return object_parents_flush(repo_root, addr);
    }

    char shard[80];
    if (!object_shard_suffix(addr, shard, sizeof(shard)))
        LOG_FAIL("vcs", "shard path too long");
    char sharddir[VCS_OBJECT_PATH_MAX];
    if (!object_shard_dir(repo_root, shard, sharddir, sizeof(sharddir)))
        LOG_FAIL("vcs", "mkdir shard %s: %s", sharddir, strerror(errno));

    char tmpsuffix[128];
    if (!object_tmp_suffix(tmpsuffix, sizeof(tmpsuffix)))
        LOG_FAIL("vcs", "tmp path too long");
    char tmp[VCS_OBJECT_PATH_MAX];
    if (!zvcs_path(repo_root, tmpsuffix, tmp, sizeof(tmp)))
        LOG_FAIL("vcs", "tmp path too long");

    struct platform_private_file staged;
    struct platform_private_file_identity staged_identity;
    if (!object_staged_file_create(tmp, &staged, &staged_identity))
        LOG_FAIL("vcs", "open tmp %s: %s", tmp, strerror(errno));
    bool ok = object_stage_publish(repo_root, tmp, final, content, len,
                                   replace, &staged, &staged_identity);
    ok = object_publish_barriers(repo_root, addr, ok);
    if (!ok) LOG_FAIL("vcs", "durable object publication failed");
    return ok;
}

static bool object_write(const char *repo_root, const uint8_t addr[32],
                         const uint8_t *content, size_t len)
{
    return object_write_mode(repo_root, addr, content, len, false);
}

bool vcs_object_put(const char *repo_root, const uint8_t *content, size_t len,
                    uint8_t tag, uint8_t out_hash[32])
{
    if (!repo_root || !out_hash || (len > 0 && !content))
        LOG_FAIL("vcs", "null arg to object_put");
    uint8_t hash[32];
    vcs_sha3_tag(tag, content, len, hash);
    memcpy(out_hash, hash, 32);
    return object_write(repo_root, hash, content, len);
}

bool vcs_object_put_addressed(const char *repo_root, const uint8_t address[32],
                              const uint8_t *content, size_t len)
{
    if (!repo_root || !address || (len > 0 && !content))
        LOG_FAIL("vcs", "null arg to object_put_addressed");
    return object_write(repo_root, address, content, len);
}

bool vcs_object_put_repair(const char *repo_root, const uint8_t *content,
                           size_t len, uint8_t tag, uint8_t out_hash[32],
                           bool *repaired)
{
    if (repaired) *repaired = false;
    if (!repo_root || !out_hash || (len > 0 && !content))
        LOG_FAIL("vcs", "null arg to object_put_repair");
    vcs_sha3_tag(tag, content, len, out_hash);
    bool existed = vcs_object_has(repo_root, out_hash);
    uint8_t *existing = NULL;
    size_t existing_len = 0;
    if (existed && vcs_object_get(repo_root, out_hash, tag, &existing,
                       &existing_len) == 0) {
        bool same = existing_len == len &&
            (len == 0 || memcmp(existing, content, len) == 0);
        free(existing);
        return same && object_parents_flush(repo_root, out_hash);
    }
    bool ok = object_write_mode(repo_root, out_hash, content, len, existed);
    if (ok && repaired) *repaired = existed;
    return ok;
}

bool vcs_object_put_addressed_repair(const char *repo_root,
                                     const uint8_t address[32],
                                     const uint8_t *content, size_t len,
                                     bool *repaired)
{
    if (repaired) *repaired = false;
    if (!repo_root || !address || (len > 0 && !content))
        LOG_FAIL("vcs", "null arg to object_put_addressed_repair");
    bool existed = vcs_object_has(repo_root, address);
    uint8_t *existing = NULL;
    size_t existing_len = 0;
    int loaded = existed
        ? vcs_object_load_raw(repo_root, address, &existing, &existing_len)
        : -1;
    if (loaded == 0 && existing_len == len &&
        (len == 0 || memcmp(existing, content, len) == 0)) {
        free(existing);
        return object_parents_flush(repo_root, address);
    }
    free(existing);
    bool ok = object_write_mode(repo_root, address, content, len, existed);
    if (ok && repaired) *repaired = existed;
    return ok;
}

/* Link count must come from the retained descriptor, not a pathname precheck.
 * A strict read refuses legacy staging aliases without retiring them. */
static bool object_single_link(const struct platform_positioned_file *file)
{
    intptr_t native = platform_positioned_file_native_fd(file);
    if (native == -1) return false;
#if defined(_WIN32)
    BY_HANDLE_FILE_INFORMATION info;
    return GetFileInformationByHandle((HANDLE)native, &info) && info.nNumberOfLinks == 1;
#else
    struct stat st;
    return fstat((int)native, &st) == 0 && S_ISREG(st.st_mode) && st.st_nlink == 1;
#endif
}

static bool object_open_read(struct platform_positioned_file *file,
    const char *repo_root, const uint8_t addr[32], bool recover)
{
    char path[VCS_OBJECT_PATH_MAX];
    if (recover) {
        return object_path(repo_root, addr, path, sizeof(path)) &&
            object_recover_legacy_alias(repo_root, path) &&
            platform_positioned_file_open(file, path);
    }
    /* Empty root yields /.zvcs/objects/...; remove only that leading slash
     * and resolve all components beneath the caller's existing repo root. */
    return object_path("", addr, path, sizeof(path)) &&
        platform_positioned_file_open_beneath(file, repo_root, path + 1) &&
        object_single_link(file);
}

/* Read the whole object file at addr into *out (caller frees). No hash
 * verification here — the caller owns it. */
static int object_read(const char *repo_root, const uint8_t addr[32],
                       size_t maximum_bytes, bool recover,
                       uint8_t **out, size_t *out_len)
{
    *out = NULL;
    *out_len = 0;
    struct platform_positioned_file file;
    struct platform_positioned_file_snapshot before, after;
    platform_positioned_file_init(&file);
    if (!object_open_read(&file, repo_root, addr, recover) ||
        !platform_positioned_file_snapshot(&file, &before)) {
        platform_positioned_file_close(&file);
        LOG_ERR("vcs", "object read open or descriptor validation refused");
    }
    if (before.size > VCS_OBJECT_MAX_BYTES) {
        platform_positioned_file_close(&file);
        LOG_ERR("vcs", "object too large: %llu",
                (unsigned long long)before.size);
    }
    if (before.size > maximum_bytes) {
        platform_positioned_file_close(&file);
        return -2; /* caller-owned pre-read byte bound */
    }
    size_t len = (size_t)before.size;
    uint8_t *buf = NULL;
    if (len > 0) {
        buf = zcl_malloc(len, "vcs_object_read");
        if (!buf) { platform_positioned_file_close(&file); LOG_ERR("vcs", "malloc %zu", len); }
        int64_t nr = platform_positioned_file_read(&file, buf, len, 0);
        if (nr != (int64_t)len) {
            free(buf); platform_positioned_file_close(&file);
            LOG_ERR("vcs", "short object read");
        }
    }
    bool stable = (recover || object_single_link(&file)) &&
                  platform_positioned_file_snapshot(&file, &after) &&
                  platform_positioned_file_snapshot_equal(&before, &after);
    platform_positioned_file_close(&file);
    if (!stable) { free(buf); LOG_ERR("vcs", "object changed while read"); }
    *out = buf;
    *out_len = len;
    return 0;
}

int vcs_object_get(const char *repo_root, const uint8_t hash[32], uint8_t tag,
                   uint8_t **out_content, size_t *out_len)
{
    if (out_content) *out_content = NULL;
    if (out_len) *out_len = 0;
    if (!repo_root || !hash || !out_content || !out_len)
        LOG_ERR("vcs", "null arg to object_get");
    uint8_t *buf = NULL;
    size_t len = 0;
    if (object_read(repo_root, hash, VCS_OBJECT_MAX_BYTES, true, &buf, &len) != 0)
        return -1;
    uint8_t recomputed[32];
    vcs_sha3_tag(tag, buf, len, recomputed);
    if (memcmp(recomputed, hash, 32) != 0) {
        free(buf);
        LOG_ERR("vcs", "hash mismatch reading object (corruption)");
    }
    *out_content = buf;
    *out_len = len;
    return 0;
}

int vcs_object_load_raw(const char *repo_root, const uint8_t address[32],
                        uint8_t **out_content, size_t *out_len)
{
    if (out_content) *out_content = NULL;
    if (out_len) *out_len = 0;
    if (!repo_root || !address || !out_content || !out_len)
        LOG_ERR("vcs", "null arg to object_load_raw");
    return object_read(repo_root, address, VCS_OBJECT_MAX_BYTES, true,
                       out_content, out_len);
}

int vcs_object_load_raw_bounded(const char *repo_root,
                                const uint8_t address[32],
                                size_t maximum_bytes,
                                uint8_t **out_content, size_t *out_len)
{
    if (out_content) *out_content = NULL;
    if (out_len) *out_len = 0;
    if (!repo_root || !address || !out_content || !out_len)
        LOG_ERR("vcs", "null arg to object_load_raw_bounded");
    return object_read(repo_root, address, maximum_bytes, true,
                       out_content, out_len);
}

int vcs_object_load_raw_readonly_bounded(const char *repo_root,
    const uint8_t address[32], size_t maximum_bytes,
    uint8_t **out_content, size_t *out_len)
{
    if (out_content) *out_content = NULL;
    if (out_len) *out_len = 0;
    if (!repo_root || !address || !out_content || !out_len)
        LOG_ERR("vcs", "null arg to readonly object read");
    return object_read(repo_root, address, maximum_bytes, false, out_content, out_len);
}

int vcs_object_get_readonly_bounded(const char *repo_root,
    const uint8_t hash[32], uint8_t tag, size_t maximum_bytes,
    uint8_t **out_content, size_t *out_len)
{
    if (out_content) *out_content = NULL;
    if (out_len) *out_len = 0;
    if (!repo_root || !hash || !out_content || !out_len)
        LOG_ERR("vcs", "null arg to readonly tagged object read");
    uint8_t *bytes = NULL; size_t len = 0;
    int result = object_read(repo_root, hash, maximum_bytes, false, &bytes, &len);
    if (result != 0) return result;
    uint8_t actual[32];
    vcs_sha3_tag(tag, bytes, len, actual);
    if (memcmp(actual, hash, 32)) {
        free(bytes);
        LOG_ERR("vcs", "readonly object hash mismatch");
    }
    *out_content = bytes; *out_len = len;
    return 0;
}
