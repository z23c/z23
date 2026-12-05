/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 * Purpose: signed, independent-inode epoch object tree harvest and restore. */
#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif
#include "dev_proof_warm_tree.h"
#include "sha3/sha3.h"

#include <stdio.h>
#include <string.h>

static bool tree_result(char *why, size_t cap, const char *failure)
{
    if (why && cap)
        (void)snprintf(why, cap, "%s", failure ? failure : "");
    return failure == NULL;
}

static bool tree_nonzero(const uint8_t *bytes, size_t len)
{
    if (!bytes)
        return false;
    uint8_t nonzero = 0;
    for (size_t i = 0; i < len; ++i)
        nonzero |= bytes[i];
    return nonzero != 0;
}

static bool tree_valid_rel(const char *path)
{
    if (!path || !*path || *path == '/' || strchr(path, '\\'))
        return false;
    const char *part = path;
    for (const char *p = path;; ++p) {
        if (*p != '/' && *p != '\0')
            continue;
        size_t len = (size_t)(p - part);
        if (len == 0 || (len == 1 && part[0] == '.') ||
            (len == 2 && part[0] == '.' && part[1] == '.'))
            return false;
        if (*p == '\0')
            return true;
        part = p + 1;
    }
}

bool zcl_dev_warm_tree_compute_key(const char *epoch_id, const char *rel_obj_path,
                                  const uint8_t source_tree_sha3[32],
                                  struct zcl_dev_warm_key *out)
{
    static const char domain[] = "z23.warm_tree.key.v1";
    static const uint8_t nul = 0;
    if (!epoch_id || !*epoch_id || !tree_valid_rel(rel_obj_path) ||
        !tree_nonzero(source_tree_sha3, 32) || !out)
        return false;
    struct sha3_256_ctx hash;
    sha3_256_init(&hash);
    sha3_256_write(&hash, (const uint8_t *)domain, sizeof(domain) - 1);
    sha3_256_write(&hash, (const uint8_t *)epoch_id, strlen(epoch_id));
    sha3_256_write(&hash, &nul, 1);
    sha3_256_write(&hash, (const uint8_t *)rel_obj_path, strlen(rel_obj_path));
    sha3_256_write(&hash, &nul, 1);
    sha3_256_write(&hash, source_tree_sha3, 32);
    sha3_256_finalize(&hash, out->closure_sha3);
    return true;
}

#if !defined(_WIN32)
#include "base/hex.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <sys/stat.h>
#include <unistd.h>

static int tree_open_flags(void)
{
    return O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC;
}

static int tree_open_component(int dir, const char *part, size_t len)
{
    char leaf[PATH_MAX];
    if (len == 0 || len >= sizeof(leaf))
        return -1;
    memcpy(leaf, part, len);
    leaf[len] = '\0';
    if (strcmp(leaf, ".") == 0)
        return fcntl(dir, F_DUPFD_CLOEXEC, 0);
    return openat(dir, leaf, tree_open_flags());
}

static int tree_open_dir(const char *path)
{
    if (!path || !*path || (path[1] && path[strlen(path) - 1] == '/'))
        return -1;
    int dir = open(path[0] == '/' ? "/" : ".", tree_open_flags());
    const char *part = path + (path[0] == '/');
    while (dir >= 0 && *part) {
        const char *slash = strchr(part, '/');
        size_t len = slash ? (size_t)(slash - part) : strlen(part);
        int next = tree_open_component(dir, part, len);
        (void)close(dir);
        dir = next;
        part = slash ? slash + 1 : part + len;
    }
    return dir;
}

static bool tree_object_name(const char *name)
{
    size_t len = strlen(name);
    return len > 2 && strcmp(name + len - 2, ".o") == 0;
}

static bool tree_walk(int dir, int store, const uint8_t sk[96], char rel[PATH_MAX],
                      const char *epoch_id, const uint8_t source_tree_sha3[32],
                      struct zcl_dev_warm_tree_stats *stats, char *why, size_t why_cap);

static const char *tree_visit(int dir, int store, const char *name,
                              const uint8_t sk[96], char rel[PATH_MAX],
                              const char *epoch_id, const uint8_t source_tree_sha3[32],
                              struct zcl_dev_warm_tree_stats *stats,
                              char *why, size_t why_cap)
{
    struct stat st;
    if (fstatat(dir, name, &st, AT_SYMLINK_NOFOLLOW) != 0)
        return "warm_tree_entry_stat_failed";
    if (S_ISDIR(st.st_mode)) {
        int child = openat(dir, name, tree_open_flags());
        if (child < 0)
            return "warm_tree_directory_open_failed";
        bool ok = tree_walk(child, store, sk, rel, epoch_id, source_tree_sha3,
                            stats, why, why_cap);
        (void)close(child);
        return ok ? NULL : "warm_tree_recursive_walk_failed";
    }
    if (!S_ISREG(st.st_mode)) {
        ++stats->skipped;
        return tree_object_name(name) ? "warm_tree_nonregular_object_refused" : NULL;
    }
    if (!tree_object_name(name)) {
        ++stats->skipped;
        return NULL;
    }
    struct zcl_dev_warm_key key;
    if (!zcl_dev_warm_tree_compute_key(epoch_id, rel, source_tree_sha3, &key))
        return "warm_tree_invalid_object_path";
    if (!zcl_dev_warm_seal_store_at(store, sk, dir, name, &key, why, why_cap))
        return "warm_tree_store_failed";
    ++stats->harvested;
    return NULL;
}

static bool tree_walk(int dir, int store, const uint8_t sk[96], char rel[PATH_MAX],
                      const char *epoch_id, const uint8_t source_tree_sha3[32],
                      struct zcl_dev_warm_tree_stats *stats, char *why, size_t why_cap)
{
    int stream_fd = fcntl(dir, F_DUPFD_CLOEXEC, 0);
    DIR *stream = stream_fd >= 0 ? fdopendir(stream_fd) : NULL;
    if (!stream) {
        if (stream_fd >= 0)
            (void)close(stream_fd);
        return tree_result(why, why_cap, "warm_tree_directory_stream_failed");
    }
    size_t base = strlen(rel);
    const char *failure = NULL;
    errno = 0;
    struct dirent *entry;
    while (!failure && (entry = readdir(stream)) != NULL) {
        if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0)
            continue;
        int n = snprintf(rel + base, PATH_MAX - base, "%s%s", base ? "/" : "", entry->d_name);
        if (n < 0 || (size_t)n >= PATH_MAX - base)
            failure = "warm_tree_path_too_long";
        else
            failure = tree_visit(dir, store, entry->d_name, sk, rel, epoch_id,
                                 source_tree_sha3, stats, why, why_cap);
        rel[base] = '\0';
        errno = 0;
    }
    if (!failure && errno != 0)
        failure = "warm_tree_directory_read_failed";
    if (closedir(stream) != 0 && !failure)
        failure = "warm_tree_directory_close_failed";
    return tree_result(why, why_cap, failure);
}

static int tree_cache_missing(int store, const struct zcl_dev_warm_key *key)
{
    char name[2 * 32 + sizeof(".seal")];
    zcl_hex_encode(key->closure_sha3, 32, name);
    memcpy(name + 64, ".seal", sizeof(".seal"));
    struct stat st;
    if (fstatat(store, name, &st, AT_SYMLINK_NOFOLLOW) == 0)
        return S_ISREG(st.st_mode) ? 0 : -1;
    return errno == ENOENT ? 1 : -1;
}

static int tree_parent(int root, const char *rel)
{
    int dir = fcntl(root, F_DUPFD_CLOEXEC, 0);
    if (dir < 0)
        return -1;
    char path[PATH_MAX];
    if (strlen(rel) >= sizeof(path)) {
        (void)close(dir);
        return -1;
    }
    memcpy(path, rel, strlen(rel) + 1);
    const char *part = path;
    for (char *p = path; (p = strchr(p, '/')) != NULL;) {
        *p = '\0';
        if (mkdirat(dir, part, 0700) != 0 && errno != EEXIST) {
            (void)close(dir);
            return -1;
        }
        int next = openat(dir, part, tree_open_flags());
        (void)close(dir);
        if (next < 0)
            return -1;
        dir = next;
        *p++ = '/';
        part = p;
    }
    return dir;
}

static bool tree_harvest_valid(const char *store_dir, const uint8_t sk[96],
                               const char *epoch_id, const uint8_t source_tree_sha3[32],
                               const struct zcl_dev_warm_tree_stats *stats)
{
    return store_dir && epoch_id && *epoch_id && stats && tree_nonzero(sk, 96) &&
           tree_nonzero(source_tree_sha3, 32);
}

static const char *tree_seed_one(int store, int dest, const uint8_t expected_pk[48],
                                 const char *epoch_id, const uint8_t source_tree_sha3[32],
                                 const char *rel, struct zcl_dev_warm_tree_stats *stats,
                                 char *why, size_t why_cap)
{
    struct zcl_dev_warm_key key;
    if (!zcl_dev_warm_tree_compute_key(epoch_id, rel, source_tree_sha3, &key))
        return "warm_tree_unsafe_relative_path";
    int missing = tree_cache_missing(store, &key);
    if (missing < 0)
        return "warm_tree_cache_lookup_failed";
    if (missing) {
        ++stats->missed;
        return NULL;
    }
    int parent = tree_parent(dest, rel);
    if (parent < 0)
        return "warm_tree_destination_parent_failed";
    const char *leaf = strrchr(rel, '/');
    leaf = leaf ? leaf + 1 : rel;
    bool ok = zcl_dev_warm_seal_restore_at(store, expected_pk, parent, leaf,
                                           &key, why, why_cap);
    (void)close(parent);
    if (!ok)
        return "warm_tree_restore_refused";
    ++stats->restored;
    return NULL;
}

static bool tree_seed_valid(const char *store_dir, const uint8_t expected_pk[48],
                            const char *epoch_id, const uint8_t source_tree_sha3[32],
                            const char *const *paths, size_t count,
                            const struct zcl_dev_warm_tree_stats *stats)
{
    return store_dir && epoch_id && *epoch_id && stats && (!count || paths) &&
           tree_nonzero(expected_pk, 48) && tree_nonzero(source_tree_sha3, 32);
}
#endif

bool zcl_dev_warm_tree_harvest(const char *store_dir, const uint8_t sk[96],
                              const char *epoch_dir, const char *epoch_id,
                              const uint8_t source_tree_sha3[32],
                              struct zcl_dev_warm_tree_stats *stats,
                              char *why, size_t why_cap)
{
#if !defined(_WIN32)
    if (stats)
        memset(stats, 0, sizeof(*stats));
    if (!tree_harvest_valid(store_dir, sk, epoch_id, source_tree_sha3, stats))
        return tree_result(why, why_cap, "warm_tree_missing_argument");
    int store = tree_open_dir(store_dir);
    int dir = tree_open_dir(epoch_dir);
    if (store < 0 || dir < 0) {
        if (store >= 0) (void)close(store);
        if (dir >= 0) (void)close(dir);
        return tree_result(why, why_cap, "warm_tree_epoch_open_failed");
    }
    char rel[PATH_MAX] = "";
    bool ok = tree_walk(dir, store, sk, rel, epoch_id, source_tree_sha3,
                        stats, why, why_cap);
    if (close(store) != 0 && ok)
        ok = tree_result(why, why_cap, "warm_tree_store_close_failed");
    if (close(dir) != 0 && ok)
        return tree_result(why, why_cap, "warm_tree_epoch_close_failed");
    return ok;
#else
    (void)store_dir; (void)sk; (void)epoch_dir; (void)epoch_id;
    (void)source_tree_sha3; (void)stats;
    return tree_result(why, why_cap, "warm_tree_unsupported_win32");
#endif
}

bool zcl_dev_warm_tree_seed(const char *store_dir, const uint8_t expected_pk[48],
                           const char *dest_epoch_dir, const char *epoch_id,
                           const uint8_t source_tree_sha3[32],
                           const char *const *rel_obj_paths, size_t count,
                           struct zcl_dev_warm_tree_stats *stats,
                           char *why, size_t why_cap)
{
#if !defined(_WIN32)
    if (stats)
        memset(stats, 0, sizeof(*stats));
    if (!tree_seed_valid(store_dir, expected_pk, epoch_id, source_tree_sha3,
                         rel_obj_paths, count, stats))
        return tree_result(why, why_cap, "warm_tree_missing_argument");
    int store = tree_open_dir(store_dir);
    int dest = tree_open_dir(dest_epoch_dir);
    if (store < 0 || dest < 0) {
        if (store >= 0) (void)close(store);
        if (dest >= 0) (void)close(dest);
        return tree_result(why, why_cap, "warm_tree_seed_directory_open_failed");
    }
    const char *failure = NULL;
    for (size_t i = 0; i < count && !failure; ++i)
        failure = tree_seed_one(store, dest, expected_pk, epoch_id, source_tree_sha3,
                                rel_obj_paths[i], stats, why, why_cap);
    if (close(store) != 0 && !failure)
        failure = "warm_tree_store_close_failed";
    if (close(dest) != 0 && !failure)
        failure = "warm_tree_destination_close_failed";
    return tree_result(why, why_cap, failure);
#else
    (void)store_dir; (void)expected_pk; (void)dest_epoch_dir; (void)epoch_id;
    (void)source_tree_sha3; (void)rel_obj_paths; (void)count; (void)stats;
    return tree_result(why, why_cap, "warm_tree_unsupported_win32");
#endif
}
