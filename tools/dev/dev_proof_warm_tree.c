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
#include "util/write_all.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <sys/stat.h>
#include <unistd.h>

enum { DEPFILE_LIMIT = 64 * 1024 };
static const char dep_path_chars[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_./+-";

struct dep_edit {
    struct zcl_dev_warm_tree_epoch epoch;
    const char *object;
    bool restore;
};

struct dep_output {
    char bytes[DEPFILE_LIMIT];
    size_t used;
};

static int tree_open_dir(const char *path);

static bool dep_append(struct dep_output *out, const char *text, size_t n)
{
    if (n > sizeof(out->bytes) - out->used)
        return false;
    memcpy(out->bytes + out->used, text, n);
    out->used += n;
    return true;
}

static const char *dep_suffix(const char *path, const char *prefix, size_t n)
{
    return strncmp(path, prefix, n) == 0 && path[n] == '/' ? path + n + 1 : NULL;
}

static const char *dep_epoch_path(const struct dep_edit *edit, const char *path)
{
    if (edit->restore)
        return dep_suffix(path, "@", 1);
    const char *suffix = dep_suffix(path, edit->epoch.dir, strlen(edit->epoch.dir));
    const char *make = edit->epoch.make_dir;
    return !suffix && make ? dep_suffix(path, make, strlen(make)) : suffix;
}

static size_t dep_repo_length(const struct dep_edit *edit)
{
    const char *dir = edit->epoch.dir, *make = edit->epoch.make_dir;
    if (!make || dir[0] != '/')
        return 0;
    size_t len = strlen(dir), relative = strlen(make);
    if (len <= relative || strcmp(dir + len - relative, make) ||
        dir[len - relative - 1] != '/')
        return 0;
    return len - relative - 1;
}

static bool dep_system_path(const char *path)
{
    return dep_suffix(path, "/usr/include", sizeof("/usr/include") - 1) ||
           dep_suffix(path, "/usr/local/include", sizeof("/usr/local/include") - 1) ||
           dep_suffix(path, "/usr/lib/gcc", sizeof("/usr/lib/gcc") - 1) ||
           dep_suffix(path, "/usr/lib/clang", sizeof("/usr/lib/clang") - 1);
}

static bool dep_clean_path(const char *path)
{
    return path[0] != '.' && strspn(path, dep_path_chars) == strlen(path) &&
           tree_valid_rel(path);
}

static bool dep_pop_dir(const struct dep_edit *edit, char *path, size_t *used)
{
    size_t root = dep_repo_length(edit);
    if (!root || !*used)
        return false;
    char dir[PATH_MAX];
    int n = snprintf(dir, sizeof(dir), "%.*s/%s", (int)root, edit->epoch.dir, path);
    if (n < 0 || (size_t)n >= sizeof(dir))
        return false;
    /* Removing ".." changes meaning after a symlink. Check every component
     * of the prefix through the same no-follow walk used for epoch roots. */
    int fd = tree_open_dir(dir);
    if (fd < 0)
        return false;
    (void)close(fd);
    char *slash = strrchr(path, '/');
    *used = slash ? (size_t)(slash - path) : 0;
    path[*used] = 0;
    return true;
}

static bool dep_normalize_repo(const struct dep_edit *edit, const char *path,
                               char clean[PATH_MAX])
{
    size_t used = 0;
    for (;;) {
        size_t n = strcspn(path, "/");
        if (!n)
            return false;
        if (n == 2 && path[0] == '.' && path[1] == '.') {
            if (!dep_pop_dir(edit, clean, &used))
                return false;
        } else if (n != 1 || *path != '.') {
            if (used)
                clean[used++] = '/';
            memcpy(clean + used, path, n);
            used += n;
            clean[used] = 0;
        }
        if (!path[n])
            return used && dep_clean_path(clean);
        path += n + 1;
    }
}

static bool dep_prereq_emit(struct dep_output *out, const struct dep_edit *edit,
                            const char *path)
{
    if (path[0] == '/') {
        size_t root = edit->restore ? 0 : dep_repo_length(edit);
        const char *repo = root ? dep_suffix(path, edit->epoch.dir, root) : NULL;
        if (repo)
            path = repo;
        else
            return dep_system_path(path) && dep_clean_path(path + 1) &&
                   dep_append(out, path, strlen(path));
    }
    if (dep_clean_path(path))
        return dep_append(out, path, strlen(path));
    char clean[PATH_MAX];
    /* Keep the traversed directories in the dependency spelling so both
     * generations must resolve the path. Epoch paths need a direct prefix
     * for relocation, so refuse paths that only enter it after folding. */
    return dep_normalize_repo(edit, path, clean) && !dep_epoch_path(edit, clean) &&
           dep_append(out, path, strlen(path));
}

static bool dep_epoch_emit(struct dep_output *out, const struct dep_edit *edit,
                           const char *suffix)
{
    const char *prefix = !edit->restore ? "@" :
        (edit->epoch.make_dir ? edit->epoch.make_dir : edit->epoch.dir);
    return dep_clean_path(suffix) && strlen(prefix) + strlen(suffix) + 1 < PATH_MAX &&
           dep_append(out, prefix, strlen(prefix)) && dep_append(out, "/", 1) &&
           dep_append(out, suffix, strlen(suffix));
}

static bool dep_token(struct dep_output *out, const struct dep_edit *edit,
                      const char **cursor, bool object)
{
    const char *start = *cursor;
    size_t n = strspn(start, dep_path_chars);
    if (edit->restore && start[0] == '@')
        n = 1 + strspn(start + 1, dep_path_chars);
    char token[PATH_MAX];
    if (!n || n >= sizeof(token))
        return false;
    memcpy(token, start, n);
    token[n] = 0;
    *cursor += n;
    const char *path = strncmp(token, "./", 2) == 0 ? token + 2 : token;
    const char *epoch = dep_epoch_path(edit, path);
    if (object && (!epoch || strcmp(epoch, edit->object)))
        return false;
    if (epoch)
        return dep_epoch_emit(out, edit, epoch);
    return dep_prereq_emit(out, edit, path);
}

/* Only the compiler's single dependency rule and empty -MP rules are
 * accepted. Emit a canonical rule so Make never sees input punctuation. */
static bool dep_main_rule(const char **cursor, struct dep_output *out,
                          const struct dep_edit *edit)
{
    const char *p = *cursor;
    if (!dep_token(out, edit, &p, true) || *p++ != ':' || !dep_append(out, ":", 1))
        return false;
    size_t count = 0;
    for (;;) {
        p += strspn(p, " \t");
        if (p[0] == '\\' && p[1] == '\n') {
            p += 2;
            continue;
        }
        if (*p == '\n')
            break;
        if (!dep_append(out, " ", 1) || !dep_token(out, edit, &p, false))
            return false;
        if (*p != ' ' && *p != '\t' && *p != '\n')
            return false;
        ++count;
    }
    *cursor = p + 1;
    return count && dep_append(out, "\n", 1);
}

static bool dep_empty_rules(const char *p, struct dep_output *out,
                            const struct dep_edit *edit)
{
    while (*p) {
        if (*p == '\n') {
            ++p;
            continue;
        }
        if (!dep_token(out, edit, &p, false) || *p++ != ':')
            return false;
        p += strspn(p, " \t");
        if (*p++ != '\n' || !dep_append(out, ":\n", 2))
            return false;
    }
    return true;
}

static bool dep_read(int fd, char *input, size_t n)
{
    while (n) {
        ssize_t got = read(fd, input, n);
        if (got < 0 && errno == EINTR)
            continue;
        if (got <= 0)
            return false;
        input += (size_t)got;
        n -= (size_t)got;
    }
    return true;
}

static bool dep_edit_stage(int fd, const void *context)
{
    struct stat st;
    char input[DEPFILE_LIMIT + 1];
    struct dep_output out = {0};
    if (fstat(fd, &st) || st.st_size <= 0 || (uint64_t)st.st_size > DEPFILE_LIMIT ||
        lseek(fd, 0, SEEK_SET) != 0)
        return false;
    size_t n = (size_t)st.st_size;
    if (!dep_read(fd, input, n) || memchr(input, 0, n))
        return false;
    input[n] = 0;
    const char *p = input;
    return dep_main_rule(&p, &out, context) && dep_empty_rules(p, &out, context) &&
           lseek(fd, 0, SEEK_SET) == 0 && zcl_write_all(fd, out.bytes, out.used) &&
           ftruncate(fd, (off_t)out.used) == 0;
}

static bool tree_epoch_valid(struct zcl_dev_warm_tree_epoch epoch)
{
    if (!epoch.dir || !*epoch.dir || strlen(epoch.dir) >= PATH_MAX ||
        !dep_clean_path(epoch.dir + (epoch.dir[0] == '/')))
        return false;
    return !epoch.make_dir || (strlen(epoch.make_dir) < PATH_MAX && dep_clean_path(epoch.make_dir));
}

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

static bool tree_dep(const char *epoch_id, const uint8_t closure[32], const char *rel,
                     char path[PATH_MAX], struct zcl_dev_warm_companion *dep)
{
    size_t n = strlen(rel);
    if (n >= PATH_MAX || !tree_object_name(rel))
        return false;
    memcpy(path, rel, n + 1);
    path[n - 1] = 'd';
    const char *slash = strrchr(path, '/');
    dep->leaf = slash ? slash + 1 : path;
    dep->limit = DEPFILE_LIMIT;
    dep->edit = dep_edit_stage;
    return zcl_dev_warm_tree_compute_key(epoch_id, path, closure, &dep->key);
}

static bool tree_walk(int dir, int store, const uint8_t sk[96], char rel[PATH_MAX],
                      struct zcl_dev_warm_tree_epoch epoch,
                      const char *epoch_id, const uint8_t source_tree_sha3[32],
                      struct zcl_dev_warm_tree_stats *stats, char *why, size_t why_cap);

static const char *tree_store_pair(int store, const uint8_t sk[96], int dir,
                                  const char *name, const struct dep_edit *edit,
                                  const char *epoch_id, const uint8_t closure[32],
                                  struct zcl_dev_warm_tree_stats *stats)
{
    struct zcl_dev_warm_key key;
    char dep_path[PATH_MAX];
    struct zcl_dev_warm_companion dep = {.context = edit};
    if (!dep_clean_path(edit->object) ||
        !zcl_dev_warm_tree_compute_key(epoch_id, edit->object, closure, &key) ||
        !tree_dep(epoch_id, closure, edit->object, dep_path, &dep))
        return "warm_tree_invalid_object_path";
    enum zcl_dev_warm_pair_result result = zcl_dev_warm_seal_store_pair_at(store, sk, dir, name,
                                                                        &key, &dep);
    if (result == ZCL_DEV_WARM_PAIR_REFUSED)
        return "warm_tree_store_failed";
    if (result == ZCL_DEV_WARM_PAIR_MISSED)
        ++stats->skipped;
    else
        ++stats->harvested;
    return NULL;
}

static const char *tree_visit(int dir, int store, const char *name,
                              const uint8_t sk[96], char rel[PATH_MAX],
                              struct zcl_dev_warm_tree_epoch epoch,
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
        bool ok = tree_walk(child, store, sk, rel, epoch, epoch_id, source_tree_sha3,
                            stats, why, why_cap);
        (void)close(child);
        return ok ? NULL : "warm_tree_recursive_walk_failed";
    }
    if (!S_ISREG(st.st_mode)) {
        ++stats->skipped;
        return tree_object_name(name) ? "warm_tree_nonregular_object_refused" : NULL;
    }
    if (!tree_object_name(name)) {
        size_t len = strlen(name);
        if (len > 2 && !strcmp(name + len - 2, ".d"))
            return NULL;
        ++stats->skipped;
        return NULL;
    }
    const struct dep_edit edit = {epoch, rel, false};
    return tree_store_pair(store, sk, dir, name, &edit, epoch_id, source_tree_sha3, stats);
}

static bool tree_walk(int dir, int store, const uint8_t sk[96], char rel[PATH_MAX],
                      struct zcl_dev_warm_tree_epoch epoch,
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
            failure = tree_visit(dir, store, entry->d_name, sk, rel, epoch, epoch_id,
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
                                 struct zcl_dev_warm_tree_epoch epoch,
                                 const char *epoch_id, const uint8_t source_tree_sha3[32],
                                 const char *rel, struct zcl_dev_warm_tree_stats *stats)
{
    struct zcl_dev_warm_key key;
    char dep_path[PATH_MAX];
    const struct dep_edit edit = {epoch, rel, true};
    struct zcl_dev_warm_companion dep = {.context = &edit};
    if (!rel || !dep_clean_path(rel) ||
        !zcl_dev_warm_tree_compute_key(epoch_id, rel, source_tree_sha3, &key) ||
        !tree_dep(epoch_id, source_tree_sha3, rel, dep_path, &dep))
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
    enum zcl_dev_warm_pair_result result =
        zcl_dev_warm_seal_restore_pair_at(store, expected_pk, parent, leaf, &key, &dep);
    (void)close(parent);
    if (result == ZCL_DEV_WARM_PAIR_REFUSED)
        return "warm_tree_restore_refused";
    if (result == ZCL_DEV_WARM_PAIR_READY)
        ++stats->restored;
    else
        ++stats->missed;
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
                              struct zcl_dev_warm_tree_epoch epoch, const char *epoch_id,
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
    int dir = tree_epoch_valid(epoch) ? tree_open_dir(epoch.dir) : -1;
    if (store < 0 || dir < 0) {
        if (store >= 0) (void)close(store);
        if (dir >= 0) (void)close(dir);
        return tree_result(why, why_cap, "warm_tree_epoch_open_failed");
    }
    char rel[PATH_MAX] = "";
    bool ok = tree_walk(dir, store, sk, rel, epoch, epoch_id, source_tree_sha3,
                        stats, why, why_cap);
    if (close(store) != 0 && ok)
        ok = tree_result(why, why_cap, "warm_tree_store_close_failed");
    if (close(dir) != 0 && ok)
        return tree_result(why, why_cap, "warm_tree_epoch_close_failed");
    return ok;
#else
    (void)store_dir; (void)sk; (void)epoch; (void)epoch_id;
    (void)source_tree_sha3; (void)stats;
    return tree_result(why, why_cap, "warm_tree_unsupported_win32");
#endif
}

bool zcl_dev_warm_tree_seed(const char *store_dir, const uint8_t expected_pk[48],
                           struct zcl_dev_warm_tree_epoch epoch, const char *epoch_id,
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
    int dest = tree_epoch_valid(epoch) ? tree_open_dir(epoch.dir) : -1;
    if (store < 0 || dest < 0) {
        if (store >= 0) (void)close(store);
        if (dest >= 0) (void)close(dest);
        return tree_result(why, why_cap, "warm_tree_seed_directory_open_failed");
    }
    const char *failure = NULL;
    for (size_t i = 0; i < count && !failure; ++i)
        failure = tree_seed_one(store, dest, expected_pk, epoch, epoch_id,
                                source_tree_sha3, rel_obj_paths[i], stats);
    if (close(store) != 0 && !failure)
        failure = "warm_tree_store_close_failed";
    if (close(dest) != 0 && !failure)
        failure = "warm_tree_destination_close_failed";
    return tree_result(why, why_cap, failure);
#else
    (void)store_dir; (void)expected_pk; (void)epoch; (void)epoch_id;
    (void)source_tree_sha3; (void)rel_obj_paths; (void)count; (void)stats;
    return tree_result(why, why_cap, "warm_tree_unsupported_win32");
#endif
}
