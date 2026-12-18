/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: the zcl.fastobj.v1 object-set carrier (vcs/fastobj_carrier.h). */

#if defined(__linux__)
#define _GNU_SOURCE
#endif
#define _POSIX_C_SOURCE 200809L

#include "vcs/fastobj_carrier.h"

#if !defined(_WIN32)
#include "base/hex.h"
#include "base/safe_alloc.h"
#include "platform/positioned_file.h"
#include "platform/fd_path.h"
#include "sha3/sha3.h"
#include "vcs/fastobj.h"
#include "vcs/package_content.h"
#include "vcs/package_manifest.h"

#include "fastobj_carrier_priv.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

/* An object near the whole-package cap is not a translation unit. */
#define FASTOBJ_CARRIER_MAX_OBJECT_BYTES VCS_PACKAGE_STORE_MAX_PACKAGE_BYTES

static const char carrier_dir[] = VCS_FASTOBJ_CARRIER_DIR "/";
/* ── small local io helpers (the contexts/commons/modules/vcs revert convention) ─────────── */
static bool fc_read_file(const char *cache_dir, const char *relative,
                         size_t cap, uint8_t **out, size_t *out_len)
{
    struct platform_positioned_file file;
    platform_positioned_file_init(&file);
    bool opened = cache_dir
        ? platform_positioned_file_open_beneath(&file, cache_dir, relative)
        : platform_positioned_file_open(&file, relative);
    if (!opened)
        return false;
    uint64_t size = 0;
    if (!platform_positioned_file_size(&file, &size) || size > cap) {
        platform_positioned_file_close(&file);
        return false;
    }
    size_t len = (size_t)size;
    uint8_t *buf = zcl_malloc(len ? len : 1u, "fastobj-carrier-read");
    if (!buf) {
        platform_positioned_file_close(&file);
        return false;
    }
    size_t got = 0;
    while (got < len) {
        int64_t n = platform_positioned_file_read(&file, buf + got,
                                                  len - got, got);
        if (n <= 0) {
            free(buf);
            platform_positioned_file_close(&file);
            return false;
        }
        got += (size_t)n;
    }
    platform_positioned_file_close(&file);
    *out = buf;
    *out_len = len;
    return true;
}

/* Unsupported filesystems retain named staging. Other creation failures refuse
 * before writing; publication failures never switch staging mechanisms. */
static int fc_stage_open(int dirfd, const char *tmp, mode_t mode,
                          bool *anonymous)
{
    *anonymous = false;
#if defined(__linux__)
    int fd = openat(dirfd, ".", O_TMPFILE | O_WRONLY | O_CLOEXEC, mode);
    if (fd >= 0) {
        *anonymous = true;
        return fd;
    }
    if (errno != EOPNOTSUPP && errno != EINVAL && errno != EISDIR &&
        errno != ENOSYS)
        return -1;
#endif
    return openat(dirfd, tmp, O_WRONLY | O_CREAT | O_EXCL |
                               O_CLOEXEC | O_NOFOLLOW, mode);
}

static bool fc_stage_write(int fd, const uint8_t *bytes, size_t len)
{
    size_t put = 0;
    while (put < len) {
        ssize_t n = write(fd, bytes + put, len - put);
        if (n <= 0)
            return false;
        put += (size_t)n;
    }
    return fsync(fd) == 0;
}

/* Write through the verified shard descriptor, without following or replacing
 * a cache member. Anonymous staging releases its unpublished inode on death. */
static bool fc_atomic_write_at(int dirfd, const char *name,
                               const uint8_t *bytes, size_t len,
                               mode_t mode)
{
    char tmp[128];
    int tn = snprintf(tmp, sizeof(tmp), "%s.zfctmp.%ld", name,
                      (long)getpid());
    if (tn <= 0 || (size_t)tn >= sizeof(tmp))
        return false;
    bool anonymous = false;
    int fd = fc_stage_open(dirfd, tmp, mode, &anonymous);
    if (fd < 0)
        return false;
    bool ok = fc_stage_write(fd, bytes, len);
#if defined(__linux__)
    if (ok && anonymous) {
        char source[128];
        ok = platform_fd_path(source, sizeof(source), fd, NULL) &&
             linkat(AT_FDCWD, source, dirfd, name, AT_SYMLINK_FOLLOW) == 0;
    }
#endif
    if (close(fd) != 0)
        ok = false;
    if (ok && !anonymous && linkat(dirfd, tmp, dirfd, name, 0) != 0)
        ok = false;
    if (!anonymous && unlinkat(dirfd, tmp, 0) != 0)
        ok = false;
    return ok;
}

static bool fc_mkdir_p(const char *path)
{
    char buf[4096];
    size_t len = strlen(path);
    if (len == 0 || len >= sizeof(buf))
        return false;
    memcpy(buf, path, len + 1);
    for (char *p = buf + 1; *p; p++) {
        if (*p != '/')
            continue;
        *p = '\0';
        if (mkdir(buf, 0700) != 0 && errno != EEXIST) {
            *p = '/';
            return false;
        }
        *p = '/';
    }
    return mkdir(buf, 0700) == 0 || errno == EEXIST;
}

static int fc_admit_shard(const char *cache_dir, const char *key)
{
    int root = open(cache_dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (root < 0)
        return -1;
    if (mkdirat(root, "objects", 0700) != 0 && errno != EEXIST) {
        close(root);
        return -1;
    }
    int objects = openat(root, "objects", O_RDONLY | O_DIRECTORY |
                                          O_NOFOLLOW | O_CLOEXEC);
    close(root);
    if (objects < 0)
        return -1;
    char prefix[3] = {key[0], key[1], '\0'};
    if (mkdirat(objects, prefix, 0700) != 0 && errno != EEXIST) {
        close(objects);
        return -1;
    }
    int shard = openat(objects, prefix, O_RDONLY | O_DIRECTORY |
                                       O_NOFOLLOW | O_CLOEXEC);
    close(objects);
    return shard;
}

static bool fc_read_file_at(int dirfd, const char *name, size_t cap,
                            uint8_t **out, size_t *out_len)
{
    int fd = openat(dirfd, name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        return false;
    struct stat st;
    bool ok = fstat(fd, &st) == 0 && S_ISREG(st.st_mode) &&
              st.st_size >= 0 && (uint64_t)st.st_size <= cap;
    size_t len = ok ? (size_t)st.st_size : 0;
    uint8_t *buf = ok ? zcl_malloc(len ? len : 1u, "fastobj-admit-read") : NULL;
    ok = ok && buf != NULL;
    for (size_t got = 0; ok && got < len;) {
        ssize_t n = read(fd, buf + got, len - got);
        if (n <= 0)
            ok = false;
        else
            got += (size_t)n;
    }
    if (close(fd) != 0)
        ok = false;
    if (!ok) {
        free(buf);
        return false;
    }
    *out = buf;
    *out_len = len;
    return true;
}

static bool fc_is_lower_hex(const char *s, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        char c = s[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')))
            return false;
    }
    return true;
}

static bool fc_cache_relative_paths(const char *key, char *obj,
                                    size_t obj_cap, char *side,
                                    size_t side_cap)
{
    if (!key || strlen(key) != 64u || !fc_is_lower_hex(key, 64u))
        return false;
    int on = snprintf(obj, obj_cap, "objects/%.2s/%s.o", key, key + 2);
    int sn = snprintf(side, side_cap, "objects/%.2s/%s.json", key,
                      key + 2);
    return on > 0 && (size_t)on < obj_cap && sn > 0 &&
           (size_t)sn < side_cap;
}

static DIR *fc_open_shard(DIR *shards, const char *name, bool *skip,
                          char *err, size_t err_cap)
{
    *skip = false;
    struct stat st;
    if (fstatat(dirfd(shards), name, &st, AT_SYMLINK_NOFOLLOW) != 0) {
        (void)snprintf(err, err_cap,
                       "cache shard %.2s changed during scan", name);
        return NULL;
    }
    if (S_ISLNK(st.st_mode)) {
        (void)snprintf(err, err_cap, "linked cache shard %.2s", name);
        return NULL;
    }
    if (!S_ISDIR(st.st_mode)) {
        *skip = true;
        return NULL;
    }
    int fd = openat(dirfd(shards), name,
                    O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        (void)snprintf(err, err_cap,
                       "cache shard %.2s changed during open", name);
        return NULL;
    }
    DIR *d = fdopendir(fd);
    if (!d) {
        close(fd);
        (void)snprintf(err, err_cap,
                       "cache shard %.2s cannot be scanned", name);
    }
    return d;
}

/* ── entry scanning ─────────────────────────────────────────────────── */

/* One cache entry: the full 64-hex key (shard dir + basename) and which
 * pair members were seen (bit 1 = object, bit 2 = sidecar) so a torn
 * pair refuses. */
struct fc_entry {
    char key[65];
    uint8_t members;
};

static int fc_entry_cmp(const void *a, const void *b)
{
    return strcmp(((const struct fc_entry *)a)->key,
                  ((const struct fc_entry *)b)->key);
}

/* A cache scan that finds no valid entries reaches the sort with list ==
 * NULL and n == 0 (qsort's base is declared nonnull — UB for a no-op
 * sort). Keep the guard in the small sorting helper. */
static void fc_entries_sort(struct fc_entry *list, size_t n)
{
    if (n > 1)
        qsort(list, n, sizeof(*list), fc_entry_cmp);
}

static DIR *fc_scan_objects(const char *cache_dir, char *err, size_t err_cap)
{
    char objects[4096];
    int on = snprintf(objects, sizeof(objects), "%s/objects", cache_dir);
    if (on <= 0 || (size_t)on >= sizeof(objects)) {
        (void)snprintf(err, err_cap, "cache path overflow");
        return NULL;
    }
    int rootfd = open(cache_dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW |
                                 O_CLOEXEC);
    if (rootfd < 0) {
        (void)snprintf(err, err_cap,
                       "cache root unavailable or linked: %s", cache_dir);
        return NULL;
    }
    int objectsfd = openat(rootfd, "objects", O_RDONLY | O_DIRECTORY |
                                              O_NOFOLLOW | O_CLOEXEC);
    close(rootfd);
    if (objectsfd < 0) {
        (void)snprintf(err, err_cap,
                       "objects/ unavailable or linked under %s", cache_dir);
        return NULL;
    }
    DIR *shards = fdopendir(objectsfd);
    if (!shards) {
        close(objectsfd);
        (void)snprintf(err, err_cap, "cannot scan objects/ under %s",
                       cache_dir);
        return NULL;
    }
    return shards;
}

static bool fc_entry_add(struct fc_entry **list, size_t *n, size_t *cap,
                          const char key[65], uint8_t member,
                          char *err, size_t err_cap)
{
    for (size_t i = 0; i < *n; i++) {
        if (strcmp((*list)[i].key, key) == 0) {
            (*list)[i].members |= member;
            return true;
        }
    }
    if (*n == *cap) {
        if (*cap > SIZE_MAX / 2u / sizeof(**list)) {
            (void)snprintf(err, err_cap, "entry scan size overflow");
            return false;
        }
        size_t want = *cap ? *cap * 2u : 64u;
        struct fc_entry *grown = zcl_realloc(*list,
            want * sizeof(**list), "fastobj-carrier-scan");
        if (!grown) {
            (void)snprintf(err, err_cap, "entry scan alloc");
            return false;
        }
        *list = grown;
        *cap = want;
    }
    memcpy((*list)[*n].key, key, 65);
    (*list)[*n].members = member;
    (*n)++;
    return true;
}

static bool fc_scan_member(const char *shard, const struct dirent *e,
                            struct fc_entry **list, size_t *n, size_t *cap,
                            char *err, size_t err_cap)
{
    size_t namelen = strlen(e->d_name);
    /* A member is <62 hex>.o or <62 hex>.json; anything else is
     * not a cache entry and is ignored. */
    bool is_obj = namelen == 64 && strcmp(e->d_name + 62, ".o") == 0;
    bool is_side = namelen == 67 && strcmp(e->d_name + 62, ".json") == 0;
    if ((!is_obj && !is_side) || !fc_is_lower_hex(e->d_name, 62))
        return true;
    char key[65];
    key[0] = shard[0];
    key[1] = shard[1];
    memcpy(key + 2, e->d_name, 62);
    key[64] = '\0';
    return fc_entry_add(list, n, cap, key, is_obj ? 1u : 2u, err, err_cap);
}

static bool fc_entries_valid(const struct fc_entry *list, size_t n,
                              char *err, size_t err_cap)
{
    bool ok = true;
    if (ok) {
        for (size_t i = 0; i < n; i++) {
            if (list[i].members != 3u) {
                (void)snprintf(err, err_cap,
                               "torn cache entry %.64s (%s missing)",
                               list[i].key,
                               (list[i].members & 1u) ? "sidecar"
                                                      : "object");
                ok = false;
            }
        }
    }
    if (ok && n > VCS_FASTOBJ_CARRIER_MAX_ENTRIES) {
        (void)snprintf(err, err_cap,
                       "cache holds %zu entries (cap %u)", n,
                       VCS_FASTOBJ_CARRIER_MAX_ENTRIES);
        ok = false;
    }
    return ok;
}

/* Collect the sorted entry keys of a fastobj cache. A pair member with
 * no twin is a torn entry and refuses. */
static bool fc_scan_cache(const char *cache_dir, struct fc_entry **entries,
                          size_t *count, char *err, size_t err_cap)
{
    *entries = NULL;
    *count = 0;
    DIR *shards = fc_scan_objects(cache_dir, err, err_cap);
    if (!shards) return false;
    struct fc_entry *list = NULL;
    size_t n = 0, cap = 0;
    bool ok = true;
    struct dirent *sh;
    while (ok && (sh = readdir(shards)) != NULL) {
        if (strlen(sh->d_name) != 2 || !fc_is_lower_hex(sh->d_name, 2))
            continue;
        bool skip = false;
        DIR *d = fc_open_shard(shards, sh->d_name, &skip, err, err_cap);
        if (!d) {
            if (skip) continue;
            ok = false;
            break;
        }
        struct dirent *e;
        while (ok && (e = readdir(d)) != NULL)
            ok = fc_scan_member(sh->d_name, e, &list, &n, &cap, err, err_cap);
        closedir(d);
    }
    closedir(shards);
    if (ok) ok = fc_entries_valid(list, n, err, err_cap);
    if (!ok) {
        free(list);
        return false;
    }
    fc_entries_sort(list, n);
    *entries = list;
    *count = n;
    return true;
}

static bool fc_read_chunk_at(struct platform_positioned_file *file,
                             uint8_t *buf, size_t want, uint64_t offset,
                             size_t *got_out)
{
    size_t got = 0;
    while (got < want) {
        int64_t n = platform_positioned_file_read(
            file, buf + got, want - got, offset + got);
        if (n < 0) {
            *got_out = got;
            return false;
        }
        if (n == 0)
            break;
        got += (size_t)n;
    }
    *got_out = got;
    return true;
}

/* Stream one object file: compute every 1 MiB chunk hash (canonical
 * content.v2 chunk identity) and the whole-file SHA3-256 in one pass,
 * without holding the object in memory. Exactly `size` bytes must be
 * consumed across exactly chunk_count chunks. */
static bool fc_hash_object_stream(const char *cache_dir,
                                  const char *relative, uint64_t size,
                                  uint8_t *chunk_hashes_out,
                                  uint32_t chunk_count,
                                  uint8_t file_sha3_out[32])
{
    struct platform_positioned_file file;
    platform_positioned_file_init(&file);
    if (!platform_positioned_file_open_beneath(&file, cache_dir, relative))
        return false;
    uint8_t *buf = zcl_malloc(VCS_PACKAGE_CHUNK_BYTES, "fastobj-carrier-chunk");
    if (!buf) {
        platform_positioned_file_close(&file);
        return false;
    }
    struct sha3_256_ctx whole;
    sha3_256_init(&whole);
    uint32_t hashed_chunks = 0;
    uint64_t hashed_bytes = 0;
    bool ok = true;
    while (ok && hashed_bytes < size) {
        size_t want = VCS_PACKAGE_CHUNK_BYTES;
        if ((uint64_t)want > size - hashed_bytes)
            want = (size_t)(size - hashed_bytes);
        size_t got = 0;
        ok = fc_read_chunk_at(&file, buf, want, hashed_bytes, &got);
        if (!ok || got == 0) {
            if (ok)
                ok = false; /* short file: fewer bytes than stat claimed */
            break;
        }
        if (!vcs_package_chunk_hash(buf, got, chunk_hashes_out +
                                             (size_t)hashed_chunks * 32u)) {
            ok = false;
            break;
        }
        sha3_256_write(&whole, buf, got);
        hashed_bytes += got;
        hashed_chunks++;
    }
    if (ok && (hashed_chunks != chunk_count || hashed_bytes != size))
        ok = false;
    free(buf);
    platform_positioned_file_close(&file);
    if (ok)
        sha3_256_finalize(&whole, file_sha3_out);
    return ok;
}

static bool fc_open_cache_object(const char *cache_dir, const char *key,
                                 struct platform_positioned_file *file,
                                 uint64_t *size)
{
    char obj_rel[96], side_rel[96];
    if (!fc_cache_relative_paths(key, obj_rel, sizeof(obj_rel), side_rel,
                                 sizeof(side_rel)) ||
        !platform_positioned_file_open_beneath(file, cache_dir, obj_rel))
        return false;
    if (!platform_positioned_file_size(file, size) ||
        *size > FASTOBJ_CARRIER_MAX_OBJECT_BYTES) {
        platform_positioned_file_close(file);
        return false;
    }
    return true;
}

/* Verify one cache entry pair: sidecar schema + key-at-filename + object
 * hash. Only the sidecar is held in memory; the object is streamed. */
static bool fc_verify_entry(const char *cache_dir, const char *key,
                            uint8_t **side_out, size_t *side_len,
                            uint64_t *object_len_out,
                            uint8_t *chunk_hashes, uint32_t chunk_count,
                            uint8_t object_sha3_out[32],
                            char *err, size_t err_cap)
{
    char obj_path[4096], side_path[4096];
    char obj_rel[96], side_rel[96];
    if (!vcs_fastobj_cache_paths(cache_dir, key, obj_path,
                                 sizeof(obj_path), side_path,
                                 sizeof(side_path)) ||
        !fc_cache_relative_paths(key, obj_rel, sizeof(obj_rel), side_rel,
                                 sizeof(side_rel))) {
        (void)snprintf(err, err_cap, "entry %.16s...: path overflow", key);
        return false;
    }
    struct stat st;
    if (stat(obj_path, &st) != 0 || !S_ISREG(st.st_mode) ||
        (uint64_t)st.st_size > FASTOBJ_CARRIER_MAX_OBJECT_BYTES) {
        (void)snprintf(err, err_cap,
                       "entry %.16s...: object unreadable or over cap",
                       key);
        return false;
    }
    if (!fc_read_file(cache_dir, side_rel, VCS_FASTOBJ_SIDECAR_MAX_BYTES,
                      side_out, side_len)) {
        (void)snprintf(err, err_cap, "entry %.16s...: sidecar unreadable",
                       key);
        return false;
    }
    uint8_t expect[32];
    if (!vcs_fastobj_sidecar_verify(*side_out, *side_len, key, expect, err,
                                    err_cap)) {
        free(*side_out);
        *side_out = NULL;
        return false;
    }
    uint64_t size = (uint64_t)st.st_size;
    if (!fc_hash_object_stream(cache_dir, obj_rel, size, chunk_hashes,
                               chunk_count, object_sha3_out)) {
        free(*side_out);
        *side_out = NULL;
        (void)snprintf(err, err_cap,
                       "entry %.16s...: object read failed", key);
        return false;
    }
    if (memcmp(object_sha3_out, expect, 32) != 0) {
        free(*side_out);
        *side_out = NULL;
        (void)snprintf(err, err_cap,
                       "entry %.16s...: object does not hash to its "
                       "sidecar object_sha3", key);
        return false;
    }
    *object_len_out = size;
    memcpy(object_sha3_out, expect, 32);
    return true;
}

void fc_fill_stats(const struct vcs_package_manifest *manifest,
                   uint32_t entries, uint64_t object_bytes,
                   struct vcs_fastobj_carrier_stats *stats)
{
    if (!stats)
        return;
    memset(stats, 0, sizeof(*stats));
    stats->entries = entries;
    stats->object_bytes = object_bytes;
    stats->files = (uint32_t)manifest->count;
    for (size_t i = 0; i < manifest->count; i++) {
        stats->total_bytes += manifest->files[i].size;
        stats->chunks += manifest->files[i].chunk_count;
    }
}

const char *fc_store_err(enum vcs_package_store_result r)
{
    return vcs_package_store_result_string(r);
}

/* ── export ─────────────────────────────────────────────────────────── */

static bool fc_export_alloc_arrays(size_t count, uint8_t ***sides,
                                   size_t **side_lens, uint8_t **chunk_hashes,
                                   char *err, size_t err_cap)
{
    bool ok = true;
    *sides = zcl_calloc(count, sizeof(**sides), "fastobj-admit-sides");
    *side_lens = zcl_calloc(count, sizeof(**side_lens), "fastobj-admit-lens");
    *chunk_hashes = zcl_malloc((size_t)(FASTOBJ_CARRIER_MAX_OBJECT_BYTES /
                                        VCS_PACKAGE_CHUNK_BYTES + 1u) *
                               32u, "fastobj-admit-chunks");
    if (!*sides || !*side_lens || !*chunk_hashes) {
        (void)snprintf(err, err_cap, "entry alloc failed");
        ok = false;
    }
    return ok;
}

static bool fc_export_add_entry(const char *cache_dir,
                                const struct fc_entry *entry,
                                uint8_t **side, size_t *side_len,
                                struct vcs_package_manifest *manifest,
                                uint8_t *chunk_hashes, uint64_t *object_bytes,
                                char *err, size_t err_cap)
{
    struct stat st;
    char obj_path[4096], side_path[4096];
    char key_arg[65];
    memcpy(key_arg, entry->key, 65);
    if (!vcs_fastobj_cache_paths(cache_dir, key_arg, obj_path,
                                 sizeof(obj_path), side_path,
                                 sizeof(side_path)) ||
        stat(obj_path, &st) != 0) {
        (void)snprintf(err, err_cap, "entry %.16s...: object vanished",
                       key_arg);
        return false;
    }
    uint32_t chunks = st.st_size == 0
        ? 0u
        : (uint32_t)(((uint64_t)st.st_size +
                      VCS_PACKAGE_CHUNK_BYTES - 1u) /
                     VCS_PACKAGE_CHUNK_BYTES);
    uint64_t obj_len = 0;
    uint8_t obj_sha[32];
    if (!fc_verify_entry(cache_dir, key_arg, side, side_len, &obj_len,
                         chunk_hashes, chunks, obj_sha, err, err_cap))
        return false;
    *object_bytes += obj_len;
    char obj_cpath[4096], side_cpath[4096];
    int on = snprintf(obj_cpath, sizeof(obj_cpath), "%s%s.o",
                      carrier_dir, key_arg);
    int sn = snprintf(side_cpath, sizeof(side_cpath), "%s%s.json",
                      carrier_dir, key_arg);
    if (on <= 0 || (size_t)on >= sizeof(obj_cpath) || sn <= 0 ||
        (size_t)sn >= sizeof(side_cpath) ||
        !vcs_package_path_valid(obj_cpath) ||
        !vcs_package_path_valid(side_cpath) ||
        !vcs_package_manifest_add(manifest, obj_cpath,
                                  VCS_PACKAGE_MODE_FILE, obj_len,
                                  chunk_hashes, chunks) ||
        !vcs_package_content_add_file(manifest, side_cpath,
                                      VCS_PACKAGE_MODE_FILE, *side,
                                      *side_len)) {
        (void)snprintf(err, err_cap,
                       "entry %.16s...: manifest add failed", key_arg);
        return false;
    }
    return true;
}

static bool fc_export_put_manifest(struct vcs_package_store *store,
                                   struct vcs_package_manifest *manifest,
                                   uint8_t **wire, size_t *wire_len,
                                   uint8_t root[32], char *err,
                                   size_t err_cap)
{
    bool ok = true;
    if (!vcs_package_manifest_serialize(manifest, wire, wire_len) ||
        !vcs_package_manifest_root(manifest, root)) {
        (void)snprintf(err, err_cap, "Could not prepare the cache package file list; check the cache entries and try exporting again.");
        ok = false;
    }
    uint8_t stored_root[32] = {0};
    if (ok) {
        enum vcs_package_store_result r = vcs_package_store_put_manifest(
            store, *wire, *wire_len, stored_root);
        if (r != VCS_PACKAGE_STORE_OK) {
            (void)snprintf(err, err_cap, "store refused the carrier "
                         "manifest: %s", fc_store_err(r));
            ok = false;
        } else if (memcmp(stored_root, root, 32) != 0) {
            (void)snprintf(err, err_cap,
                           "The stored cache package does not match its expected content hash; verify the local store before retrying the export.");
            ok = false;
        }
    }
    return ok;
}

static bool fc_export_put_chunks(struct vcs_package_store *store,
                                 uint8_t root[32],
                                 struct platform_positioned_file *file,
                                 uint8_t *buf, uint64_t size,
                                 const char *obj_cpath,
                                 char *err, size_t err_cap)
{
    bool ok = true;
    uint32_t chunks = size == 0
        ? 0u
        : (uint32_t)((size + VCS_PACKAGE_CHUNK_BYTES - 1u) /
                     VCS_PACKAGE_CHUNK_BYTES);
    for (uint32_t c = 0; ok && c < chunks; c++) {
        size_t want = VCS_PACKAGE_CHUNK_BYTES, got = 0;
        while (got < want) {
            int64_t n = platform_positioned_file_read(
                file, buf + got, want - got,
                (uint64_t)c * VCS_PACKAGE_CHUNK_BYTES + got);
            if (n < 0) {
                break;
            }
            if (n == 0)
                break;
            got += (size_t)n;
        }
        enum vcs_package_store_result wr = vcs_package_store_put_chunk(
            store, root, obj_cpath, c, buf, got);
        if (wr != VCS_PACKAGE_STORE_OK) {
            (void)snprintf(err, err_cap,
                           "store refused object chunk %s[%u]: %s",
                           obj_cpath, c, fc_store_err(wr));
            ok = false;
        }
    }
    return ok;
}

static bool fc_export_put_object(struct vcs_package_store *store,
                                 uint8_t root[32], const char *cache_dir,
                                 const char *key, const char *obj_cpath,
                                 char *err, size_t err_cap)
{
    struct platform_positioned_file file;
    platform_positioned_file_init(&file);
    uint64_t size = 0;
    bool opened = fc_open_cache_object(cache_dir, key, &file, &size);
    uint8_t *buf = opened ? zcl_malloc(VCS_PACKAGE_CHUNK_BYTES,
                                       "fastobj-admit-obj") : NULL;
    if (!opened || !buf) {
        (void)snprintf(err, err_cap, "entry %.16s...: object reopen "
                     "unreadable or over cap", key);
        if (opened)
            platform_positioned_file_close(&file);
        free(buf);
        return false;
    }
    bool ok = fc_export_put_chunks(store, root, &file, buf, size, obj_cpath,
                                   err, err_cap);
    platform_positioned_file_close(&file);
    free(buf);
    return ok;
}

static bool fc_export_put_entry(struct vcs_package_store *store,
                                uint8_t root[32], const char *cache_dir,
                                const struct fc_entry *entry,
                                const uint8_t *side, size_t side_len,
                                char *err, size_t err_cap)
{
    char obj_cpath[4096], side_cpath[4096];
    (void)snprintf(obj_cpath, sizeof(obj_cpath), "%s%s.o", carrier_dir,
                   entry->key);
    (void)snprintf(side_cpath, sizeof(side_cpath), "%s%s.json",
                   carrier_dir, entry->key);
    bool ok = fc_export_put_object(store, root, cache_dir, entry->key,
                                   obj_cpath, err, err_cap);
    if (ok) {
        enum vcs_package_store_result wr =
            vcs_package_content_put_file(store, root, side_cpath,
                                         side, side_len);
        if (wr != VCS_PACKAGE_STORE_OK) {
            (void)snprintf(err, err_cap,
                           "store refused sidecar %s: %s", side_cpath,
                           fc_store_err(wr));
            ok = false;
        }
    }
    return ok;
}

static bool fc_export_check_complete(struct vcs_package_store *store,
                                     uint8_t root[32], char *err,
                                     size_t err_cap)
{
    bool ok = true;
    struct vcs_package_store_status status;
    /* bool return, not a store result code. */
    if (!vcs_package_store_package_status(store, root, &status) ||
        !status.complete) {
        (void)snprintf(err, err_cap, "carrier incomplete in store");
        ok = false;
    }
    return ok;
}

static void fc_export_free_sides(uint8_t **sides, size_t count)
{
    if (sides) {
        for (size_t i = 0; i < count; i++)
            free(sides[i]);
        free(sides);
    }
}

bool vcs_fastobj_carrier_export(const char *cache_dir,
                                struct vcs_package_store *store,
                                uint8_t root_out[32],
                                struct vcs_fastobj_carrier_stats *stats,
                                char *err, size_t err_cap)
{
    if (!cache_dir || !store || !root_out) {
        (void)snprintf(err, err_cap, "null argument");
        return false;
    }
    struct fc_entry *entries = NULL;
    size_t count = 0;
    if (!fc_scan_cache(cache_dir, &entries, &count, err, err_cap))
        return false;

    struct vcs_package_manifest manifest;
    vcs_package_manifest_init(&manifest);
    /* Sidecars stay in memory (capped small); objects are streamed, so
     * only their chunk-hash lists are retained. */
    uint8_t **sides = NULL;
    size_t *side_lens = NULL;
    uint8_t *chunk_hashes = NULL;
    bool ok = count > 0;
    if (!ok)
        (void)snprintf(err, err_cap,
                       "cache %s holds no entries", cache_dir);
    if (ok)
        ok = fc_export_alloc_arrays(count, &sides, &side_lens,
                                    &chunk_hashes, err, err_cap);
    uint64_t object_bytes = 0;
    for (size_t i = 0; ok && i < count; i++)
        ok = fc_export_add_entry(cache_dir, &entries[i], &sides[i],
                                 &side_lens[i], &manifest, chunk_hashes,
                                 &object_bytes, err, err_cap);
    uint8_t *wire = NULL;
    size_t wire_len = 0;
    uint8_t root[32] = {0};
    if (ok)
        ok = fc_export_put_manifest(store, &manifest, &wire, &wire_len,
                                    root, err, err_cap);
    /* Stream each object's chunks in from disk again at put time; the
     * sidecar is small enough to admit whole. */
    for (size_t i = 0; ok && i < count; i++)
        ok = fc_export_put_entry(store, root, cache_dir, &entries[i],
                                 sides[i], side_lens[i], err, err_cap);
    if (ok)
        ok = fc_export_check_complete(store, root, err, err_cap);
    if (ok) {
        memcpy(root_out, root, 32);
        fc_fill_stats(&manifest, (uint32_t)count, object_bytes, stats);
    }
    free(wire);
    fc_export_free_sides(sides, count);
    free(side_lens);
    free(chunk_hashes);
    vcs_package_manifest_free(&manifest);
    free(entries);
    return ok;
}

/* ── fetch (offline wire leg) now lives in fastobj_carrier_fetch.c —
 *    it moves an already-built carrier store-to-store through the
 *    public store paths only, touching no local cache directory, and
 *    shares only fc_store_err()/fc_fill_stats() from this file (through
 *    fastobj_carrier_priv.h) ──────────────────────────────────────────── */

/* ── verify / admit ─────────────────────────────────────────────────── */

/* Validate one carrier member path: exactly <prefix>/<64 hex><ext> with
 * the extension copied into ext_out. */
static bool fc_carrier_member(const char *path, const char *ext,
                              char key_out[65])
{
    size_t plen = strlen(path);
    size_t extlen = strlen(ext);
    if (plen != sizeof(carrier_dir) - 1u + 64u + extlen)
        return false;
    if (strncmp(path, carrier_dir, sizeof(carrier_dir) - 1u) != 0)
        return false;
    if (strcmp(path + plen - extlen, ext) != 0)
        return false;
    memcpy(key_out, path + sizeof(carrier_dir) - 1u, 64u);
    key_out[64] = '\0';
    return fc_is_lower_hex(key_out, 64u);
}

static bool fc_existing_entry_at(int shard, const char *obj_name,
                                 const char *side_name, bool have_obj,
                                 bool have_side, const uint8_t *obj,
                                 size_t obj_len, const uint8_t *side,
                                 size_t side_len)
{
    uint8_t *eobj = NULL, *eside = NULL;
    size_t eobj_len = 0, eside_len = 0;
    bool ok = have_obj &&
        fc_read_file_at(shard, obj_name, FASTOBJ_CARRIER_MAX_OBJECT_BYTES,
                        &eobj, &eobj_len) &&
        eobj_len == obj_len && memcmp(eobj, obj, obj_len) == 0;
    if (ok && have_side)
        ok = fc_read_file_at(shard, side_name, VCS_FASTOBJ_SIDECAR_MAX_BYTES,
                             &eside, &eside_len) &&
             eside_len == side_len && memcmp(eside, side, side_len) == 0;
    free(eobj);
    free(eside);
    return ok;
}

static bool fc_admit_entry(const char *cache_dir, const char *key,
                           const uint8_t *obj, size_t obj_len,
                           const uint8_t *side, size_t side_len,
                           char *err, size_t err_cap)
{
    int shard = fc_admit_shard(cache_dir, key);
    if (shard < 0) {
        (void)snprintf(err, err_cap,
                       "cache root, objects, or shard unavailable or linked for %.16s...",
                       key);
        return false;
    }
    char obj_name[65], side_name[68];
    (void)snprintf(obj_name, sizeof(obj_name), "%s.o", key + 2);
    (void)snprintf(side_name, sizeof(side_name), "%s.json", key + 2);
    struct stat st;
    bool have_obj = fstatat(shard, obj_name, &st, AT_SYMLINK_NOFOLLOW) == 0;
    bool have_side = fstatat(shard, side_name, &st, AT_SYMLINK_NOFOLLOW) == 0;
    bool ok;
    if (have_obj || have_side) {
        ok = fc_existing_entry_at(shard, obj_name, side_name, have_obj,
                                  have_side, obj, obj_len, side, side_len);
        bool completing = ok && !have_side;
        if (completing)
            /* A death between the two publications may leave the exact
             * object. Complete only its absent sidecar, without overwrite. */
            ok = fc_atomic_write_at(shard, side_name, side, side_len, 0600);
        if (!ok)
            (void)snprintf(err, err_cap,
                           completing
                               ? "cannot store sidecar for existing entry %.16s..."
                               : "cache CORRUPTION: existing entry %.16s... differs from the carrier",
                           key);
    } else {
        ok = fc_atomic_write_at(shard, obj_name, obj, obj_len, 0444) &&
             fc_atomic_write_at(shard, side_name, side, side_len, 0600);
        if (!ok)
            (void)snprintf(err, err_cap, "cannot store entry %.16s...", key);
    }
    close(shard);
    return ok;
}

static bool fc_carrier_check_layout(size_t count, size_t n,
                                    const char *cache_dir, char *err,
                                    size_t err_cap)
{
    bool ok = true;
    if (count % 2u != 0u || n == 0 ||
        n > VCS_FASTOBJ_CARRIER_MAX_ENTRIES) {
        (void)snprintf(err, err_cap,
                       "carrier holds %zu files — not entry pairs",
                       count);
        ok = false;
    }
    if (ok && cache_dir && !fc_mkdir_p(cache_dir)) {
        (void)snprintf(err, err_cap, "cannot create cache dir %s",
                       cache_dir);
        ok = false;
    }
    return ok;
}

static bool fc_carrier_check_pair(const struct vcs_package_manifest *manifest,
                                  size_t i, char key[65], char *err,
                                  size_t err_cap)
{
    const struct vcs_package_file *side_f = &manifest->files[2u * i];
    const struct vcs_package_file *obj_f = &manifest->files[2u * i + 1u];
    char side_key[65];
    bool ok = true;
    if (!fc_carrier_member(side_f->path, ".json", side_key) ||
        !fc_carrier_member(obj_f->path, ".o", key) ||
        strcmp(key, side_key) != 0) {
        (void)snprintf(err, err_cap,
                       "carrier files %.60s / %.60s are not an entry "
                       "pair", side_f->path, obj_f->path);
        ok = false;
    }
    if (ok && (obj_f->size > FASTOBJ_CARRIER_MAX_OBJECT_BYTES ||
               side_f->size > VCS_FASTOBJ_SIDECAR_MAX_BYTES)) {
        (void)snprintf(err, err_cap,
                       "carrier entry %.16s...: member over cap", key);
        ok = false;
    }
    return ok;
}

/* fc_carrier_apply already parsed this private manifest in canonical order
 * and matched its root. Bind each one-chunk read to that snapshot without
 * hashing the whole file list again for every object and sidecar. */
static enum vcs_package_store_result fc_carrier_read_member(
    struct vcs_package_store *store, const uint8_t root[32],
    const struct vcs_package_manifest *manifest, uint32_t index,
    uint8_t **out, size_t *len)
{
    const struct vcs_package_file *file = &manifest->files[index];
    if (file->chunk_count != 1u)
        return vcs_package_content_get_file_at(store, root, manifest, index,
                                               out, len);

    *out = NULL;
    *len = 0;
    if (file->size == 0 || file->size > VCS_PACKAGE_CHUNK_BYTES)
        return VCS_PACKAGE_STORE_ERR_CHUNK_HASH;

    size_t size = (size_t)file->size;
    uint8_t *buf = zcl_malloc(size, "fastobj-carrier-member");
    if (!buf)
        return VCS_PACKAGE_STORE_ERR_ALLOC;

    size_t got = 0;
    enum vcs_package_store_result result = vcs_package_store_get_chunk_at_into(
        store, root, index, 0, buf, size, &got);
    if (result == VCS_PACKAGE_STORE_OK &&
        !vcs_package_verify_chunk(file, 0, buf, got))
        result = VCS_PACKAGE_STORE_ERR_CHUNK_HASH;
    if (result != VCS_PACKAGE_STORE_OK) {
        free(buf);
        return result == VCS_PACKAGE_STORE_ERR_LIMIT
            ? VCS_PACKAGE_STORE_ERR_CHUNK_HASH : result;
    }

    *out = buf;
    *len = got;
    return VCS_PACKAGE_STORE_OK;
}

static bool fc_carrier_admit_pair(struct vcs_package_store *store,
                                  const uint8_t root[32],
                                  const struct vcs_package_manifest *manifest,
                                  size_t i, const char *key,
                                  const char *cache_dir,
                                  uint64_t *object_bytes,
                                  char *err, size_t err_cap)
{
    uint8_t *obj = NULL, *side = NULL;
    size_t obj_len = 0, side_len = 0;
    enum vcs_package_store_result r1 = fc_carrier_read_member(
        store, root, manifest, (uint32_t)(2u * i + 1u), &obj, &obj_len);
    enum vcs_package_store_result r2 = fc_carrier_read_member(
        store, root, manifest, (uint32_t)(2u * i), &side, &side_len);
    if (r1 != VCS_PACKAGE_STORE_OK || r2 != VCS_PACKAGE_STORE_OK) {
        free(obj);
        free(side);
        (void)snprintf(err, err_cap, "entry %.16s...: %s", key,
                       fc_store_err(r1 != VCS_PACKAGE_STORE_OK ? r1
                                                               : r2));
        return false;
    }
    uint8_t expect[32];
    bool entry_ok = vcs_fastobj_sidecar_verify(side, side_len, key,
                                               expect, err, err_cap);
    if (entry_ok) {
        uint8_t actual[32];
        zcl_sha3_256(obj, obj_len, actual);
        if (memcmp(actual, expect, 32) != 0) {
            (void)snprintf(err, err_cap,
                           "entry %.16s...: object does not hash to "
                           "its sidecar object_sha3", key);
            entry_ok = false;
        }
    }
    if (entry_ok && cache_dir)
        entry_ok = fc_admit_entry(cache_dir, key, obj, obj_len, side,
                                  side_len, err, err_cap);
    if (entry_ok)
        *object_bytes += obj_len;
    free(obj);
    free(side);
    return entry_ok;
}

/* Walk one carrier root in the store, verifying every entry pair; when
 * `cache_dir` is non-NULL each verified pair also lands in the receiving
 * cache (admit). A NULL cache_dir is the read-only walk behind
 * vcs_fastobj_carrier_verify(): it changes nothing, not even a directory,
 * so serve-time classification re-proves bytes this node already holds
 * without touching a cache. */
static bool fc_carrier_apply(const char *cache_dir,
                             struct vcs_package_store *store,
                             const uint8_t root[32],
                             struct vcs_fastobj_carrier_stats *stats,
                             char *err, size_t err_cap)
{
    uint8_t *wire = NULL;
    size_t wire_len = 0;
    enum vcs_package_store_result r = vcs_package_store_get_manifest_wire(
        store, root, &wire, &wire_len);
    if (r != VCS_PACKAGE_STORE_OK) {
        (void)snprintf(err, err_cap, "store: %s", fc_store_err(r));
        return false;
    }
    struct vcs_package_manifest manifest;
    if (!vcs_package_manifest_parse(wire, wire_len, &manifest)) {
        free(wire);
        (void)snprintf(err, err_cap, "carrier manifest does not parse");
        return false;
    }
    uint8_t derived[32];
    bool ok = vcs_package_manifest_root(&manifest, derived) &&
              memcmp(derived, root, 32) == 0;
    if (!ok)
        (void)snprintf(err, err_cap,
                       "carrier manifest does not root to the given root");

    /* Canonical path order keeps each key's .json ('j' = 0x6a) immediately
     * before its .o ('o' = 0x6f) — both extensions start with '.', so the
     * first differing byte is 'j' < 'o'. Members pair as adjacent files
     * (2i = sidecar, 2i+1 = object). */
    size_t n = manifest.count / 2u;
    if (ok)
        ok = fc_carrier_check_layout(manifest.count, n, cache_dir, err,
                                     err_cap);
    uint64_t object_bytes = 0;
    for (size_t i = 0; ok && i < n; i++) {
        char key[65];
        ok = fc_carrier_check_pair(&manifest, i, key, err, err_cap) &&
             fc_carrier_admit_pair(store, root, &manifest, i, key, cache_dir,
                                   &object_bytes, err, err_cap);
    }
    if (ok)
        fc_fill_stats(&manifest, (uint32_t)n, object_bytes, stats);
    vcs_package_manifest_free(&manifest);
    free(wire);
    return ok;
}

bool vcs_fastobj_carrier_verify(struct vcs_package_store *store,
                                const uint8_t root[32],
                                char *err, size_t err_cap)
{
    if (!store || !root) {
        (void)snprintf(err, err_cap, "null argument");
        return false;
    }
    return fc_carrier_apply(NULL, store, root, NULL, err, err_cap);
}

bool vcs_fastobj_carrier_admit(const char *cache_dir,
                               struct vcs_package_store *store,
                               const uint8_t root[32],
                               struct vcs_fastobj_carrier_stats *stats,
                               char *err, size_t err_cap)
{
    if (!cache_dir || !store || !root) {
        (void)snprintf(err, err_cap, "null argument");
        return false;
    }
    return fc_carrier_apply(cache_dir, store, root, stats, err, err_cap);
}
#endif
