/* Copyright 2026 Rhett Creighton - Apache License 2.0 */
#ifndef ZCL_TEST_COMMONS_PACKAGE_CACHE_H
#define ZCL_TEST_COMMONS_PACKAGE_CACHE_H

#include "sha3/sha3.h"
#include <fcntl.h>
#include <locale.h>

extern char **environ;

#define CPT_CACHE_DOMAIN "zcl.commons_pkg_proof.v3"

enum { CPT_CACHE_KEY = 2 * SHA3_256_OUTPUT_SIZE + 1,
       CPT_CACHE_BODY = 192 };

struct cpt_cache {
    int fd;
    const char *compiler;
};

static bool cpt_cache_enabled(void)
{
    const char *value = getenv("ZCL_COMMONS_PROOF_CACHE");
    return !value || strcmp(value, "0") != 0;
}

static bool cpt_cache_absolute_path(void)
{
    const char *path = getenv("PATH");
    while (path && path[0] == '/') {
        path = strchr(path, ':');
        if (!path) return true;
        path++;
    }
    return false;
}

static bool cpt_cache_valid_locale(const char *value)
{
    if (!value || !*value) return true;
    locale_t locale = newlocale(LC_ALL_MASK, value, (locale_t)0);
    if (locale == (locale_t)0) return false;
    freelocale(locale);
    return true;
}

static bool cpt_cache_locale(void)
{
    static const char *const categories[] = {
        "LC_ALL", "LANG", "LC_CTYPE", "LC_NUMERIC", "LC_TIME", "LC_COLLATE",
        "LC_MONETARY", "LC_MESSAGES", "LC_PAPER", "LC_NAME", "LC_ADDRESS",
        "LC_TELEPHONE", "LC_MEASUREMENT", "LC_IDENTIFICATION",
    };
    for (size_t i = 0; i < sizeof categories / sizeof categories[0]; i++)
        if (!cpt_cache_valid_locale(getenv(categories[i]))) return false;
    return true;
}

static bool cpt_cache_standard_environment(void)
{
    /* These overrides can change which compiler inputs or test cases run.
     * Keep their existing behavior on the cold path. */
    static const char *const overrides[] = {
        "CPATH", "C_INCLUDE_PATH", "COMPILER_PATH", "GCC_EXEC_PREFIX",
        "LIBRARY_PATH", "LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT",
        "DYLD_INSERT_LIBRARIES", "DYLD_LIBRARY_PATH", "DYLD_FALLBACK_LIBRARY_PATH",
        "SDKROOT", "MACOSX_DEPLOYMENT_TARGET", "SOURCE_DATE_EPOCH", "LOCPATH",
        "AUDIT_ROW", "ZQA_ROW", "ZSTATS_ADD_ROW", "ZSTATS_CONTRACT_ROW",
        "ZSTATS_NONFINITE_ROW", "ZSTATS_FIX_ROW", "ZTRIE_FIX_ROW", "ZVKEXEC_GFX_LIBRARY",
    };
    for (size_t i = 0; i < sizeof overrides / sizeof overrides[0]; i++)
        if (getenv(overrides[i])) return false;
    if (!cpt_cache_absolute_path() || !cpt_cache_locale()) return false;
    locale_t locale = newlocale(LC_ALL_MASK, "", (locale_t)0);
    if (locale == (locale_t)0) return false;
    freelocale(locale);
    return true;
}

static bool cpt_cache_path(char path[CPT_ARG])
{
    const char *root = getenv("ZCL_COMMONS_PROOF_CACHE_DIR");
    const char *suffix = "";
    if (!root || !*root) {
        root = getenv("ZCL_TESTCACHE_STORE_ROOT");
        suffix = "/commons_pkg_v1";
    }
    if (!root || !*root) {
        root = getenv("ZCL_TEST_DISK_SCRATCH_ROOT");
        suffix = "/commons-pkg-proof-v1";
    }
    if (!root || !*root) {
        root = getenv("HOME");
        suffix = "/.cache/z23/commons-pkg-proof-v1";
    }
    if (!root || root[0] != '/') return false;
    int n = snprintf(path, CPT_ARG, "%s%s", root, suffix);
    if (n <= 0 || n >= CPT_ARG) return false;
    while (n > 1 && path[n - 1] == '/') path[--n] = '\0';
    return true;
}

static bool cpt_cache_mkdirs(char *path)
{
    for (char *p = strchr(path + 1, '/'); p; p = strchr(p + 1, '/')) {
        *p = '\0';
        bool ok = mkdir(path, 0700) == 0 || errno == EEXIST;
        *p = '/';
        if (!ok) return false;
    }
    return mkdir(path, 0700) == 0 || errno == EEXIST;
}

/* Receipts are local assertions. Only trust directories and receipts owned
 * by the runner's UID and protected from other users' writes. */
static bool cpt_cache_owned(const struct stat *st)
{
    return st->st_uid == geteuid() && (st->st_mode & (S_IWGRP | S_IWOTH)) == 0;
}

static int cpt_cache_open_dir(int parent, const char *name)
{
    int fd = openat(parent, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return -1;
    struct stat st;
    if (fstat(fd, &st) == 0 && cpt_cache_owned(&st)) return fd;
    (void)close(fd);
    return -1;
}

static int cpt_cache_open(void)
{
    /* Native landing proofs force ZCL_STRESS_TESTS before launching the
     * runner. A candidate's UID can forge these local receipts, so the
     * proof must run the packages cold. */
    if (getenv("ZCL_STRESS_TESTS") || getenv("ZCL_DEV_PROOF_ROOTLESS")) return -1;
    char path[CPT_ARG];
    if (!cpt_cache_enabled() || !cpt_cache_standard_environment() || !cpt_cache_path(path) ||
        !cpt_cache_mkdirs(path)) return -1;
    return cpt_cache_open_dir(AT_FDCWD, path);
}

static void cpt_cache_hash_string(struct sha3_256_ctx *hash, const char *s)
{
    sha3_256_write(hash, (const unsigned char *)s, strlen(s) + 1);
}

static void cpt_cache_hash_size(struct sha3_256_ctx *hash, uint64_t size)
{
    unsigned char bytes[8];
    for (size_t i = sizeof bytes; i > 0; i--) {
        bytes[i - 1] = (unsigned char)size;
        size >>= 8;
    }
    sha3_256_write(hash, bytes, sizeof bytes);
}

static bool cpt_cache_same_stat(const struct stat *a, const struct stat *b)
{
#if defined(__APPLE__)
    const struct timespec am = a->st_mtimespec, bm = b->st_mtimespec;
    const struct timespec ac = a->st_ctimespec, bc = b->st_ctimespec;
#else
    const struct timespec am = a->st_mtim, bm = b->st_mtim;
    const struct timespec ac = a->st_ctim, bc = b->st_ctim;
#endif
    return a->st_size == b->st_size &&
           am.tv_sec == bm.tv_sec && am.tv_nsec == bm.tv_nsec &&
           ac.tv_sec == bc.tv_sec && ac.tv_nsec == bc.tv_nsec;
}

static bool cpt_cache_hash_bytes(struct sha3_256_ctx *hash, int fd, uint64_t size)
{
    unsigned char bytes[8192];
    for (;;) {
        ssize_t n = read(fd, bytes, sizeof bytes);
        if (n < 0 && errno == EINTR) continue;
        if (n == 0) return size == 0;
        if (n < 0 || (uint64_t)n > size) return false;
        sha3_256_write(hash, bytes, (size_t)n);
        size -= (uint64_t)n;
    }
}

static bool cpt_cache_hash_file(struct sha3_256_ctx *hash, int dir,
                                const char *name, const char *path)
{
    int fd = openat(dir, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return false;
    struct stat before, after;
    bool ok = fstat(fd, &before) == 0 && S_ISREG(before.st_mode) &&
              before.st_size >= 0;
    if (ok) {
        cpt_cache_hash_string(hash, path);
        cpt_cache_hash_size(hash, (uint64_t)before.st_size);
        ok = cpt_cache_hash_bytes(hash, fd, (uint64_t)before.st_size) &&
             fstat(fd, &after) == 0 && cpt_cache_same_stat(&before, &after);
    }
    return close(fd) == 0 && ok;
}

struct cpt_cache_entries {
    char **names;
    size_t count;
    size_t capacity;
};

static bool cpt_cache_add_entry(struct cpt_cache_entries *entries,
                                const char *name, bool directory)
{
    if (entries->count == entries->capacity) {
        if (entries->capacity > SIZE_MAX / sizeof(char *) / 2) return false;
        size_t cap = entries->capacity ? 2 * entries->capacity : 16;
        char **names = realloc(entries->names, cap * sizeof *names);
        if (!names) return false;
        entries->names = names;
        entries->capacity = cap;
    }
    size_t len = strlen(name);
    char *entry = malloc(len + 2);
    if (!entry) return false;
    memcpy(entry, name, len);
    if (directory) entry[len++] = '/';
    entry[len] = '\0';
    entries->names[entries->count++] = entry;
    return true;
}

static bool cpt_cache_read_dir(DIR *dir, struct cpt_cache_entries *entries)
{
    for (;;) {
        errno = 0;
        const struct dirent *entry = readdir(dir);
        if (!entry) return errno == 0;
        const char *name = entry->d_name;
        if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0) continue;
        struct stat st;
        if (fstatat(dirfd(dir), name, &st, AT_SYMLINK_NOFOLLOW) != 0)
            return false;
        bool directory = S_ISDIR(st.st_mode);
        if ((!directory && !S_ISREG(st.st_mode)) ||
            !cpt_cache_add_entry(entries, name, directory)) return false;
    }
}

static int cpt_cache_entry_cmp(const void *a, const void *b)
{
    return strcmp(*(char *const *)a, *(char *const *)b);
}

static bool cpt_cache_env_relevant(const char *entry)
{
    static const char *const controls[] = {
        "ZCL_COMMONS_PROOF_CACHE=", "ZCL_COMMONS_PROOF_CACHE_DIR=",
        "ZCL_TESTCACHE_STORE_ROOT=", "ZCL_COMMONS_TEST_JOBS=",
        "ZCL_TEST_TMPROOT=", "ZCL_TEST_TMPFS_ACTIVE=", "ZCL_TEST_TMPFS=",
        "ZCL_TEST_DISK_SCRATCH_ROOT=", "ZCL_TEST_PRIVATE_HOME=",
        "ZCL_TEST_HARNESS=", "ZCL_TEST_CANONICAL_DATADIR=",
    };
    if (strncmp(entry, "LANG=", 5) == 0 ||
        strncmp(entry, "LANGUAGE=", 9) == 0 ||
        strncmp(entry, "LC_", 3) == 0)
        return true;
    if (strncmp(entry, "ZCL_", 4) != 0) return false;
    for (size_t i = 0; i < sizeof controls / sizeof controls[0]; i++)
        if (strncmp(entry, controls[i], strlen(controls[i])) == 0) return false;
    return true;
}

static bool cpt_cache_hash_env(struct sha3_256_ctx *hash)
{
    size_t count = 0;
    for (char **e = environ; e && *e; e++)
        if (cpt_cache_env_relevant(*e)) count++;
    cpt_cache_hash_size(hash, count);
    if (count == 0) return true;
    if (count > SIZE_MAX / sizeof(char *)) return false;
    char **entries = malloc(count * sizeof *entries);
    if (!entries) return false;
    size_t i = 0;
    for (char **e = environ; e && *e; e++)
        if (cpt_cache_env_relevant(*e)) entries[i++] = *e;
    qsort(entries, count, sizeof *entries, cpt_cache_entry_cmp);
    bool ok = true;
    for (i = 0; i < count; i++) {
        const char *entry = entries[i];
        const char *eq = strchr(entry, '=');
        /* The first value of a duplicate name can depend on environment order. */
        if (!eq || (i > 0 && strncmp(entries[i - 1], entry, (size_t)(eq - entry) + 1) == 0)) {
            ok = false;
            break;
        }
        cpt_cache_hash_string(hash, entry);
    }
    free(entries);
    return ok;
}

static bool cpt_cache_hash_tree(struct sha3_256_ctx *hash, int parent,
                                const char *name, char path[CPT_ARG], size_t prefix);

static bool cpt_cache_hash_entries(struct sha3_256_ctx *hash, int dir,
                                   const struct cpt_cache_entries *entries,
                                   char path[CPT_ARG], size_t prefix)
{
    for (size_t i = 0; i < entries->count; i++) {
        char *name = entries->names[i];
        size_t len = strlen(name);
        if (len >= CPT_ARG - prefix) return false;
        memcpy(path + prefix, name, len + 1);
        if (name[len - 1] == '/') {
            name[len - 1] = '\0';
            if (!cpt_cache_hash_tree(hash, dir, name, path, prefix + len))
                return false;
        } else if (!cpt_cache_hash_file(hash, dir, name, path)) {
            return false;
        }
    }
    return true;
}

static bool cpt_cache_hash_tree(struct sha3_256_ctx *hash, int parent,
                                const char *name, char path[CPT_ARG], size_t prefix)
{
    int fd = openat(parent, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return false;
    DIR *dir = fdopendir(fd);
    if (!dir) {
        (void)close(fd);
        return false;
    }
    struct stat before, after;
    struct cpt_cache_entries entries = {0};
    bool ok = fstat(fd, &before) == 0 && cpt_cache_read_dir(dir, &entries);
    if (ok && entries.count != 0) {
        /* Sort directories with their slash so the emitted full paths are
         * bytewise sorted even for siblings such as a-, a/ and a.c. */
        qsort(entries.names, entries.count, sizeof *entries.names,
              cpt_cache_entry_cmp);
        ok = cpt_cache_hash_entries(hash, fd, &entries, path, prefix);
    }
    for (size_t i = 0; i < entries.count; i++) free(entries.names[i]);
    free(entries.names);
    ok = ok && fstat(fd, &after) == 0 && cpt_cache_same_stat(&before, &after);
    return closedir(dir) == 0 && ok;
}

static bool cpt_cache_hash_pkg(struct sha3_256_ctx *hash, int root, const char *pkg)
{
    if (pkg[0] == '.' || pkg[0] == '\0' ||
        pkg[strspn(pkg, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-")])
        return false;
    char path[CPT_ARG];
    cpt_cache_hash_string(hash, pkg);
    if (!cpt_cache_hash_tree(hash, root, pkg, path, 0)) return false;
    /* An empty path terminates each package's file list. */
    cpt_cache_hash_string(hash, "");
    return true;
}

static bool cpt_cache_key(const char *root, const char *pkg, const char *compiler,
                          const char *const *args, size_t argc,
                          char deps[][CPT_NAME], size_t nd, char key[CPT_CACHE_KEY])
{
    if (!*compiler) return false;
    int fd = open(root, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return false;
    struct sha3_256_ctx hash;
    sha3_256_init(&hash);
    cpt_cache_hash_string(&hash, CPT_CACHE_DOMAIN);
    cpt_cache_hash_string(&hash, compiler);
    cpt_cache_hash_size(&hash, argc);
    for (size_t i = 0; i < argc; i++) cpt_cache_hash_string(&hash, args[i]);
    bool ok = cpt_cache_hash_env(&hash) && cpt_cache_hash_pkg(&hash, fd, pkg);
    for (size_t i = 0; ok && i < nd; i++)
        ok = cpt_cache_hash_pkg(&hash, fd, deps[i]);
    if (close(fd) != 0 || !ok) return false;
    unsigned char digest[SHA3_256_OUTPUT_SIZE];
    sha3_256_finalize(&hash, digest);
    for (size_t i = 0; i < sizeof digest; i++) {
        const char *hex = "0123456789abcdef";
        key[2 * i] = hex[digest[i] >> 4];
        key[2 * i + 1] = hex[digest[i] & 15];
    }
    key[CPT_CACHE_KEY - 1] = '\0';
    return true;
}

static int cpt_cache_shard(const struct cpt_cache *cache, const char *key, bool create)
{
    if (cache->fd < 0 || !cpt_cache_enabled()) return -1;
    char shard[] = {key[0], key[1], '\0'};
    if (create && mkdirat(cache->fd, shard, 0700) != 0 && errno != EEXIST)
        return -1;
    return cpt_cache_open_dir(cache->fd, shard);
}

static size_t cpt_cache_receipt(char body[CPT_CACHE_BODY], const char *pkg,
                               const char *key)
{
    int n = snprintf(body, CPT_CACHE_BODY, CPT_CACHE_DOMAIN "\npkg=%s\nkey=%s\nstatus=PASS\n",
                     pkg, key);
    return n > 0 && n < CPT_CACHE_BODY ? (size_t)n : 0;
}

static bool cpt_cache_receipt_matches(int fd, const char *expected, size_t len)
{
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) ||
        !cpt_cache_owned(&st) || st.st_size != (off_t)len) return false;
    char actual[CPT_CACHE_BODY];
    size_t got = 0;
    while (got < sizeof actual) {
        ssize_t n = read(fd, actual + got, sizeof actual - got);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) return false;
        if (n == 0) return got == len && memcmp(actual, expected, len) == 0;
        got += (size_t)n;
    }
    return false;
}

static bool cpt_cache_hit(const struct cpt_cache *cache, const char *pkg, const char *key)
{
    char body[CPT_CACHE_BODY], file[CPT_CACHE_KEY + 5];
    size_t len = cpt_cache_receipt(body, pkg, key);
    if (!len) return false;
    int dir = cpt_cache_shard(cache, key, false);
    if (dir < 0) return false;
    (void)snprintf(file, sizeof file, "%s.pass", key);
    int fd = openat(dir, file, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    (void)close(dir);
    if (fd < 0) return false;
    bool hit = cpt_cache_receipt_matches(fd, body, len);
    return close(fd) == 0 && hit;
}

static bool cpt_cache_write(int fd, const char *body, size_t len)
{
    while (len) {
        ssize_t n = write(fd, body, len);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return false;
        body += n;
        len -= (size_t)n;
    }
    return true;
}

static void cpt_cache_store_pass(const struct cpt_cache *cache, const char *pkg,
                                 const char *key)
{
    char body[CPT_CACHE_BODY], file[CPT_CACHE_KEY + 5], tmp[CPT_CACHE_KEY + 32];
    size_t len = cpt_cache_receipt(body, pkg, key);
    if (!len) return;
    int dir = cpt_cache_shard(cache, key, true);
    if (dir < 0) return;
    (void)snprintf(file, sizeof file, "%s.pass", key);
    (void)snprintf(tmp, sizeof tmp, "%s.tmp.%ld", key, (long)getpid());
    int fd = openat(dir, tmp, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    if (fd >= 0) {
        bool ok = cpt_cache_write(fd, body, len);
        ok = close(fd) == 0 && ok;
        if (!ok || renameat(dir, tmp, dir, file) != 0)
            (void)unlinkat(dir, tmp, 0);
    }
    (void)close(dir);
}

#endif
