/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0.
 *
 * Internal interface for the native C23 compiler-id accelerator.
 * Emits the exact zcl.build_compiler_identity.v7 preimage and SHA-256 digest
 * produced by tools/dev/build-epoch-key.sh, with parallel driver probes,
 * single-pass directory traversal, and an ABA-resistant stat-verified cache
 * for tool and search-target SHA-256 digests.
 */

#ifndef ZCL_COMPILER_ID_FAST_H
#define ZCL_COMPILER_ID_FAST_H

#if defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE 1
#endif
#if !defined(_XOPEN_SOURCE) || _XOPEN_SOURCE < 700
#undef _XOPEN_SOURCE
#define _XOPEN_SOURCE 700
#endif
#if !defined(_POSIX_C_SOURCE) || _POSIX_C_SOURCE < 200809L
#undef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "base/hex.h"
#include "base/safe_alloc.h"
#include "base/serialize_le.h"
#include "zsha256/zsha256.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/stat.h>
#include <sys/types.h>

#ifndef ZCL_COMPILER_ID_FAST_INPUT_ID
#define ZCL_COMPILER_ID_FAST_INPUT_ID "unsealed"
#endif

#define CID_EXIT_STALE_SOURCES 86
#define CID_PATH_CAP 4096

/* Portable nanosecond stat timestamp extractors. */
static inline int64_t cid_mtime_sec(const struct stat *st)
{
#if defined(__APPLE__)
    return (int64_t)st->st_mtimespec.tv_sec;
#else
    return (int64_t)st->st_mtim.tv_sec;
#endif
}

static inline int64_t cid_mtime_nsec(const struct stat *st)
{
#if defined(__APPLE__)
    return (int64_t)st->st_mtimespec.tv_nsec;
#else
    return (int64_t)st->st_mtim.tv_nsec;
#endif
}

static inline int64_t cid_ctime_sec(const struct stat *st)
{
#if defined(__APPLE__)
    return (int64_t)st->st_ctimespec.tv_sec;
#else
    return (int64_t)st->st_ctim.tv_sec;
#endif
}

static inline int64_t cid_ctime_nsec(const struct stat *st)
{
#if defined(__APPLE__)
    return (int64_t)st->st_ctimespec.tv_nsec;
#else
    return (int64_t)st->st_ctim.tv_nsec;
#endif
}

static inline bool cid_same_snapshot(const struct stat *a, const struct stat *b)
{
    return a->st_dev == b->st_dev &&
           a->st_ino == b->st_ino &&
           a->st_mode == b->st_mode &&
           a->st_size == b->st_size &&
           cid_mtime_sec(a) == cid_mtime_sec(b) &&
           cid_mtime_nsec(a) == cid_mtime_nsec(b) &&
           cid_ctime_sec(a) == cid_ctime_sec(b) &&
           cid_ctime_nsec(a) == cid_ctime_nsec(b);
}

/* Checked growable byte buffer. */
struct cid_buf {
    unsigned char *data;
    size_t len;
    size_t cap;
    bool oom;
};

void cid_buf_init(struct cid_buf *b);
void cid_buf_free(struct cid_buf *b);
bool cid_buf_reserve(struct cid_buf *b, size_t extra);
bool cid_buf_append(struct cid_buf *b, const void *src, size_t n);
bool cid_buf_append_str0(struct cid_buf *b, const char *s);
bool cid_buf_append_c(struct cid_buf *b, unsigned char c);
char *cid_strdup(const char *s, const char *label);
char *cid_strndup(const char *s, size_t n, const char *label);
void cid_sort_cstrs(const char **arr, size_t count);

/* Open-addressed string hash set (for SEEN_TOOL and seen_linker_dirs). */
struct cid_strset {
    char **keys;
    size_t cap;
    size_t len;
};

void cid_strset_init(struct cid_strset *s);
void cid_strset_free(struct cid_strset *s);
bool cid_strset_contains(const struct cid_strset *s, const char *key);
/* Returns 1 if inserted (newly seen), 0 if already present, -1 on OOM. */
int cid_strset_insert(struct cid_strset *s, const char *key);

/* ABA-resistant stat-verified file SHA-256 cache. */
struct cid_cache_entry {
    char *path;
    uint32_t path_len;
    uint64_t dev;
    uint64_t ino;
    uint32_t mode;
    uint64_t size;
    int64_t mtime_sec;
    int64_t mtime_nsec;
    int64_t ctime_sec;
    int64_t ctime_nsec;
    uint8_t digest[ZSHA256_DIGEST_LEN];
};

struct cid_cache {
    char path[CID_PATH_CAP];
    bool enabled;
    bool dirty;
    struct cid_cache_entry *entries;
    size_t count;
    size_t cap;
    size_t loaded_count;
    size_t hits;
    size_t misses;
};

void cid_cache_init(struct cid_cache *c, const char *cache_path, bool enabled);
void cid_cache_free(struct cid_cache *c);
/* Hash regular file `resolved_path` into lowercase 64-hex `hex_out`.
 * Uses ABA-resistant stat-verified cache when enabled; fails closed on error. */
bool cid_cache_hash_file(struct cid_cache *c, const char *resolved_path,
                         char hex_out[ZSHA256_HEX_LEN]);
/* Persist updated cache atomically (best-effort; never fatal). */
void cid_cache_save(struct cid_cache *c);

/* Path & filesystem utilities (compiler_id_fast_walk.c). */
bool cid_is_regular_file(const char *path);
bool cid_is_directory(const char *path);
/* GNU `readlink -f` equivalent: canonicalizes existing prefix and appends any
 * non-existent leaf components. Returns false if unresolvable or overflow. */
bool cid_readlink_f(const char *path, char *out, size_t out_cap);

/* Result of walking one resolved search root. */
struct cid_root_result {
    char *root_spelling;
    char *resolved_path;
    /* Sorted NUL-terminated find -L inventory records (exact LC_ALL=C sort -z). */
    struct cid_buf sorted_inventory;
    /* Ordered symlink targets (realpath of regular files from physical traversal). */
    char **symlink_targets;
    size_t symlink_target_count;
    size_t symlink_target_cap;
    size_t files_visited;
    size_t links_visited;
    bool skipped;
    bool failed;
    char error_msg[512];
};

void cid_root_result_free(struct cid_root_result *r);
/* Walk `root_count` deduplicated search roots in parallel threads.
 * Returns false if any root failed closed (error written to `err_out`). */
bool cid_walk_search_roots_parallel(char **roots, size_t root_count,
                                    struct cid_root_result *results,
                                    char *err_out, size_t err_cap);

/* Bounded parallel compiler probe job (implemented in compiler_id_fast_walk.c). */
struct cid_probe_job {
    const char *label;
    char **base_argv;
    size_t base_argc;
    const char *extra[6];
    size_t extra_argc;
    bool combine_stderr;
    int rc;
    struct cid_buf out;
    struct cid_buf err;
    bool spawn_failed;
    pid_t pid;
    int fd_out;
    int fd_err;
};

void cid_run_probes_wave(struct cid_probe_job *jobs, size_t count, size_t max_conc);
bool cid_probe_output_is_transient(const struct cid_buf *b);
bool cid_verify_sources_fresh(const char *repo_root);
bool cid_get_probe_cwds(char logical[CID_PATH_CAP], char physical[CID_PATH_CAP]);
bool cid_canonical_probe_directory(struct cid_buf *text, char **argv,
                                   size_t argc, const char *cwd_logical,
                                   const char *cwd_physical);

#endif /* ZCL_COMPILER_ID_FAST_H */
