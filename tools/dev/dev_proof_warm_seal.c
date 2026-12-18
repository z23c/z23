/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 * Purpose: rootless publication and verified restore of sealed warm objects. */
#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif
#if !defined(_WIN32) && !defined(_DEFAULT_SOURCE)
#define _DEFAULT_SOURCE 1
#endif
#include "dev_proof_warm_seal.h"
#include "dev_proof_rootless_cache.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>

static bool warm_result(char *why, size_t cap, const char *failure)
{
    if (why && cap)
        (void)snprintf(why, cap, "%s", failure ? failure : "");
    return failure == NULL;
}

#if !defined(_WIN32)
#include "base/hex.h"
#include "base/serialize_le.h"
#include "platform/file_clone.h"
#include "platform/rng.h"
#include "sha3/sha3.h"
#include "slhdsa/slhdsa.h"
#include "util/write_all.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <strings.h>
#include <sys/stat.h>
#include <unistd.h>

enum {
    WARM_DIGEST = SHA3_256_OUTPUT_SIZE,
    WARM_LENGTH = 2 * WARM_DIGEST,
    WARM_MESSAGE = WARM_LENGTH + 8,
    WARM_SIGNATURE = ZCL_SLHDSA_SHAKE_192S_SIGNATURE_SIZE,
    WARM_SEAL = WARM_MESSAGE + WARM_SIGNATURE,
    WARM_NAME = 2 * WARM_DIGEST + sizeof(".seal")
};

static const uint8_t warm_domain[] = "z23.warm_obj.pq.v1";
static const char warm_prefix[] = ".z23-warm-";

struct warm_stage {
    int fd;
    char leaf[sizeof(warm_prefix) + 32];
    uint8_t digest[WARM_DIGEST];
    uint64_t len;
};

static bool warm_equal(const uint8_t *a, const uint8_t *b, size_t len)
{
    volatile uint8_t difference = 0;
    for (size_t i = 0; i < len; ++i)
        difference = (uint8_t)(difference | (a[i] ^ b[i]));
    return difference == 0;
}

static bool warm_key_valid(const struct zcl_dev_warm_key *key)
{
    static const uint8_t zero[WARM_DIGEST] = {0};
    return key && !warm_equal(key->closure_sha3, zero, sizeof(zero));
}

static void warm_name(char name[WARM_NAME], const uint8_t digest[WARM_DIGEST],
                      const char *suffix)
{
    zcl_hex_encode(digest, WARM_DIGEST, name);
    (void)snprintf(name + 2 * WARM_DIGEST, sizeof(".seal"), "%s", suffix);
}

static int warm_open_dir(const char *path, size_t len)
{
    char dir[PATH_MAX];
    while (len > 1 && path[len - 1] == '/')
        --len;
    if (len == 0 || len >= sizeof(dir))
        return -1;
    memcpy(dir, path, len);
    dir[len] = '\0';
    return open(dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
}

static int warm_open_regular(int dir, const char *leaf, struct stat *st)
{
    int fd = openat(dir, leaf, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0)
        return -1;
    if (fstat(fd, st) == 0 && S_ISREG(st->st_mode) && st->st_size >= 0)
        return fd;
    (void)close(fd);
    return -1;
}

/* An unrelated uid must be unable to replace our staged directory entry.
 * A sticky directory owned by root or this uid also protects our files. */
static bool warm_can_publish(int dir)
{
    struct stat st;
    return fstat(dir, &st) == 0 &&
           (st.st_uid == geteuid() || st.st_uid == 0) &&
           ((st.st_mode & 0022) == 0 || (st.st_mode & S_ISVTX) != 0);
}

static ssize_t warm_read(int fd, void *buf, size_t count)
{
    ssize_t n;
    do {
        n = read(fd, buf, count);
    } while (n < 0 && errno == EINTR);
    return n;
}

static bool warm_read_exact(int fd, uint8_t *buf, size_t len)
{
    while (len) {
        ssize_t n = warm_read(fd, buf, len);
        if (n <= 0)
            return false; // raw-return-ok:read-failure-reported-by-api
        buf += (size_t)n;
        len -= (size_t)n;
    }
    return true;
}

static bool warm_eof(int fd)
{
    uint8_t extra;
    return warm_read(fd, &extra, 1) == 0;
}

static bool warm_hash_copy(int src, int dst, uint64_t len, uint8_t digest[WARM_DIGEST])
{
    uint8_t buf[64 * 1024];
    struct sha3_256_ctx hash;
    sha3_256_init(&hash);
    while (len) {
        size_t count = len < sizeof(buf) ? (size_t)len : sizeof(buf);
        if (!warm_read_exact(src, buf, count))
            return false; // raw-return-ok:object-read-failure-reported-by-api
        if (dst >= 0 && !zcl_write_all(dst, buf, count))
            return false; // raw-return-ok:object-write-failure-reported-by-api
        sha3_256_write(&hash, buf, count);
        len -= count;
    }
    sha3_256_finalize(&hash, digest);
    return warm_eof(src);
}

static bool warm_transfer(int src, int dst, uint64_t len, uint8_t digest[WARM_DIGEST])
{
#if defined(__linux__)
    /* Hash the cloned inode. Reading src again could authenticate different
     * bytes if its writer changed it after FICLONE. */
    enum platform_file_clone_result cloned = platform_file_clone_fd(src, dst);
    if (cloned == PLATFORM_FILE_CLONE_CLONED)
        return warm_hash_copy(dst, -1, len, digest);
    if (cloned != PLATFORM_FILE_CLONE_UNAVAILABLE)
        return false; // raw-return-ok:clone-failure-reported-by-api
#endif
    /* The copy loop hashes exactly the buffers it writes. */
    return warm_hash_copy(src, dst, len, digest);
}

static bool warm_random(void *ctx, uint8_t *out, size_t len)
{
    (void)ctx;
    return rng_host_fill(out, len);
}

static bool warm_stage_open(int dir, struct warm_stage *stage)
{
    char leaf[sizeof(stage->leaf)];
    memcpy(leaf, warm_prefix, sizeof(warm_prefix) - 1);
    for (unsigned attempt = 0; attempt < 8u; ++attempt) {
        uint8_t nonce[16];
        if (!rng_host_fill(nonce, sizeof(nonce)))
            break;
        zcl_hex_encode(nonce, sizeof(nonce), leaf + sizeof(warm_prefix) - 1);
        int fd = openat(dir, leaf, O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
                        0600);
        if (fd >= 0) {
            stage->fd = fd;
            memcpy(stage->leaf, leaf, sizeof(leaf));
            return true;
        }
        if (errno != EEXIST)
            break;
    }
    return false; // raw-return-ok:stage-open-failure-reported-by-api
}

static void warm_stage_discard(int dir, struct warm_stage *stage)
{
    if (stage->fd >= 0)
        (void)close(stage->fd);
    if (stage->leaf[0])
        (void)unlinkat(dir, stage->leaf, 0);
}

static bool warm_stage_publish(int dir, struct warm_stage *stage, const char *leaf)
{
    struct stat opened, named;
    if (fsync(stage->fd) != 0 || fstat(stage->fd, &opened) != 0 ||
        fstatat(dir, stage->leaf, &named, AT_SYMLINK_NOFOLLOW) != 0 ||
        opened.st_nlink != 1 || opened.st_dev != named.st_dev ||
        opened.st_ino != named.st_ino)
        return false; // raw-return-ok:stage-sync-or-identity-failure-reported-by-api
    int rc = close(stage->fd);
    stage->fd = -1;
    if (rc != 0 || renameat(dir, stage->leaf, dir, leaf) != 0)
        return false; // raw-return-ok:publish-failure-reported-by-api
    stage->leaf[0] = '\0';
    return true;
}

static bool warm_capture_dep(struct warm_stage *stage, const struct zcl_dev_warm_companion *dep)
{
    struct stat st;
    if (!dep->edit(stage->fd, dep->context) || fstat(stage->fd, &st) != 0 ||
        st.st_size <= 0 || (uint64_t)st.st_size > dep->limit)
        return false;
    stage->len = (uint64_t)st.st_size;
    return lseek(stage->fd, 0, SEEK_SET) == 0 &&
           warm_hash_copy(stage->fd, -1, stage->len, stage->digest);
}

static bool warm_capture(int dir, int src_dir, const char *leaf, struct warm_stage *stage,
                         const struct zcl_dev_warm_companion *dep)
{
    struct stat st;
    int src = warm_open_regular(src_dir, leaf, &st);
    if (src < 0)
        return false;
    stage->len = (uint64_t)st.st_size;
    bool ok = (!dep || (st.st_nlink == 1 && stage->len && stage->len <= dep->limit)) &&
              warm_stage_open(dir, stage) && warm_transfer(src, stage->fd, stage->len, stage->digest);
    (void)close(src);
    return ok && (!dep || warm_capture_dep(stage, dep));
}

static const char *warm_sign_stage(int dir, const uint8_t sk[96],
                                   const struct zcl_dev_warm_key *key,
                                   const struct warm_stage *obj, struct warm_stage *record)
{
    uint8_t seal[WARM_SEAL];
    memcpy(seal, key->closure_sha3, WARM_DIGEST);
    memcpy(seal + WARM_DIGEST, obj->digest, WARM_DIGEST);
    zcl_write_u64_le(seal + WARM_LENGTH, obj->len);
    if (zcl_slhdsa_sign(ZCL_SLHDSA_SHAKE_192S, sk, ZCL_SLHDSA_SHAKE_192S_SECRET_KEY_SIZE,
                       seal, WARM_MESSAGE, warm_domain, sizeof(warm_domain) - 1,
                       warm_random, NULL, seal + WARM_MESSAGE, WARM_SIGNATURE) != ZCL_SLHDSA_OK)
        return "cannot sign warm object seal";
    if (!warm_stage_open(dir, record) || !zcl_write_all(record->fd, seal, sizeof(seal)))
        return "cannot stage warm object seal";
    return NULL;
}

static const char *warm_store(int dir, const uint8_t sk[96],
                              const struct zcl_dev_warm_key *key, struct warm_stage *obj)
{
    struct warm_stage record = {.fd = -1};
    const char *failure = warm_sign_stage(dir, sk, key, obj, &record);
    char object_name[WARM_NAME], seal_name[WARM_NAME];
    warm_name(object_name, obj->digest, ".o");
    warm_name(seal_name, key->closure_sha3, ".seal");
    /* The durable object goes first. Until the seal rename, readers see the
     * previous seal or a miss. Concurrent writers can only replace a digest
     * entry with the same bytes. A failed publication can leave an unused
     * complete object, which another seal may already reference. */
    if (!failure && (!warm_stage_publish(dir, obj, object_name) || fsync(dir) != 0))
        failure = "cannot publish durable warm object";
    if (!failure && !warm_stage_publish(dir, &record, seal_name))
        failure = "cannot publish warm object seal";
    if (!failure && fsync(dir) != 0)
        failure = "warm seal published but directory sync failed";
    warm_stage_discard(dir, &record);
    return failure;
}

static const char *warm_load_seal(int dir, const uint8_t pk[48],
                                  const struct zcl_dev_warm_key *key,
                                  uint8_t seal[WARM_SEAL])
{
    char name[WARM_NAME];
    warm_name(name, key->closure_sha3, ".seal");
    struct stat st;
    int fd = warm_open_regular(dir, name, &st);
    if (fd < 0)
        return "cannot open regular warm seal";
    bool ok = (uint64_t)st.st_size == WARM_SEAL &&
              warm_read_exact(fd, seal, WARM_SEAL) && warm_eof(fd);
    (void)close(fd);
    if (!ok)
        return "wrong warm seal size or incomplete read";
    if (!warm_equal(seal, key->closure_sha3, WARM_DIGEST))
        return "warm seal closure mismatch";
    if (zcl_slhdsa_verify(ZCL_SLHDSA_SHAKE_192S, pk, ZCL_SLHDSA_SHAKE_192S_PUBLIC_KEY_SIZE,
                         seal, WARM_MESSAGE, warm_domain, sizeof(warm_domain) - 1,
                         seal + WARM_MESSAGE, WARM_SIGNATURE) != ZCL_SLHDSA_OK)
        return "warm seal signature refused";
    return NULL;
}

static bool warm_cache_leaf(const char *leaf)
{
    size_t hex_len = 2 * WARM_DIGEST;
    if (strlen(leaf) < hex_len)
        return false; // raw-return-ok:short-leaf-outside-cache-namespace
    for (size_t i = 0; i < hex_len; ++i) {
        if (zcl_hex_nibble(leaf[i], true) < 0)
            return false; // raw-return-ok:nonhex-leaf-outside-cache-namespace
    }
    return strcasecmp(leaf + hex_len, ".o") == 0 ||
           strcasecmp(leaf + hex_len, ".seal") == 0;
}

static int warm_dest_dir(const char *path, const char **leaf, int cache_dir)
{
    const char *slash = strrchr(path, '/');
    *leaf = slash ? slash + 1 : path;
    if (!**leaf || strcmp(*leaf, ".") == 0 || strcmp(*leaf, "..") == 0 ||
        strncasecmp(*leaf, warm_prefix, sizeof(warm_prefix) - 1) == 0)
        return -1;
    int dir = slash ? warm_open_dir(path, (size_t)(slash - path) + 1)
                    : warm_open_dir(".", 1);
    if (dir < 0 || !warm_cache_leaf(*leaf))
        return dir;
    struct stat a, b;
    if (fstat(cache_dir, &a) == 0 && fstat(dir, &b) == 0 &&
        (a.st_dev != b.st_dev || a.st_ino != b.st_ino))
        return dir;
    (void)close(dir);
    return -1;
}

static const char *warm_restore_stage(int cache_dir, const uint8_t *pk,
                                     const struct zcl_dev_warm_key *key,
                                     int dest_dir, struct warm_stage *stage,
                                     const struct zcl_dev_warm_companion *dep)
{
    uint8_t seal[WARM_SEAL];
    const char *failure = warm_load_seal(cache_dir, pk, key, seal);
    if (failure)
        return failure;
    char name[WARM_NAME];
    const uint8_t *digest = seal + WARM_DIGEST;
    uint64_t len = zcl_read_u64_le(seal + WARM_LENGTH);
    warm_name(name, digest, ".o");
    struct stat st;
    int src = warm_open_regular(cache_dir, name, &st);
    if (src < 0)
        return "cannot open regular warm object";
    if ((uint64_t)st.st_size != len || (dep && (st.st_nlink != 1 || len > dep->limit)))
        failure = "wrong warm object size or link count";
    else if (!warm_stage_open(dest_dir, stage) ||
             !warm_transfer(src, stage->fd, len, stage->digest))
        failure = "cannot stage verified warm object bytes";
    else if (!warm_equal(stage->digest, digest, WARM_DIGEST))
        failure = "warm object digest mismatch";
    else if (dep && !dep->edit(stage->fd, dep->context))
        failure = "unsafe restored depfile";
    (void)close(src);
    return failure;
}

static const char *warm_restore(int cache_dir, const uint8_t *pk,
                                const struct zcl_dev_warm_key *key,
                                int dest_dir, const char *dest_leaf)
{
    if (!warm_can_publish(dest_dir))
        return "unsafe destination directory or reserved destination name";
    struct warm_stage stage = {.fd = -1};
    const char *failure = warm_restore_stage(cache_dir, pk, key, dest_dir, &stage, NULL);
    if (!failure && !warm_stage_publish(dest_dir, &stage, dest_leaf))
        failure = "cannot publish verified destination object";
    warm_stage_discard(dest_dir, &stage);
    return failure;
}

static int warm_parent_dir(const char *path, const char **leaf)
{
    const char *slash = strrchr(path, '/');
    *leaf = slash ? slash + 1 : path;
    return slash ? warm_open_dir(path, (size_t)(slash - path) + 1)
                 : warm_open_dir(".", 1);
}

static bool warm_leaf_valid(const char *leaf)
{
    return leaf && *leaf && !strchr(leaf, '/') && strcmp(leaf, ".") != 0 &&
           strcmp(leaf, "..") != 0;
}

static bool warm_dep_valid(const struct zcl_dev_warm_companion *dep)
{
    return dep && warm_key_valid(&dep->key) && warm_leaf_valid(dep->leaf) &&
           dep->limit && dep->edit;
}

static bool warm_absent(int dir, const char *leaf)
{
    struct stat st;
    return fstatat(dir, leaf, &st, AT_SYMLINK_NOFOLLOW) != 0 && errno == ENOENT;
}

/* Make the companion specific to the exact authenticated object bytes, so
 * an interrupted or concurrent harvest cannot assemble a different pair. */
static void warm_paired_key(const struct zcl_dev_warm_companion *dep,
                            const struct warm_stage *obj, struct zcl_dev_warm_key *key)
{
    uint8_t input[2 * WARM_DIGEST];
    memcpy(input, dep->key.closure_sha3, WARM_DIGEST);
    memcpy(input + WARM_DIGEST, obj->digest, WARM_DIGEST);
    sha3_256(input, sizeof(input), key->closure_sha3);
}
#endif

enum zcl_dev_warm_pair_result zcl_dev_warm_seal_store_pair_at(
    int store, const uint8_t sk[96], int source, const char *object,
    const struct zcl_dev_warm_key *key, const struct zcl_dev_warm_companion *dep)
{
#if !defined(_WIN32)
    if (!sk || !warm_dep_valid(dep) || !warm_key_valid(key) ||
        !warm_leaf_valid(object) || !warm_can_publish(store))
        return ZCL_DEV_WARM_PAIR_REFUSED;
    struct warm_stage obj = {.fd = -1}, deps = {.fd = -1};
    enum zcl_dev_warm_pair_result result = ZCL_DEV_WARM_PAIR_MISSED;
    if (warm_capture(store, source, dep->leaf, &deps, dep)) {
        result = ZCL_DEV_WARM_PAIR_REFUSED;
        if (warm_capture(store, source, object, &obj, NULL)) {
            struct zcl_dev_warm_key paired;
            warm_paired_key(dep, &obj, &paired);
            if (!warm_store(store, sk, &paired, &deps) && !warm_store(store, sk, key, &obj))
                result = ZCL_DEV_WARM_PAIR_READY;
        }
    }
    warm_stage_discard(store, &deps);
    warm_stage_discard(store, &obj);
    return result;
#else
    (void)store; (void)sk; (void)source; (void)object; (void)key; (void)dep;
    return ZCL_DEV_WARM_PAIR_REFUSED;
#endif
}

#if !defined(_WIN32)
static enum zcl_dev_warm_pair_result warm_restore_companion(
    int store, const uint8_t pk[48], int dest, struct warm_stage *obj, struct warm_stage *deps,
    const struct zcl_dev_warm_companion *dep)
{
    struct zcl_dev_warm_key paired;
    char name[WARM_NAME];
    warm_paired_key(dep, obj, &paired);
    warm_name(name, paired.closure_sha3, ".seal");
    if (warm_absent(store, name))
        return ZCL_DEV_WARM_PAIR_MISSED;
    return warm_restore_stage(store, pk, &paired, dest, deps, dep) ?
        ZCL_DEV_WARM_PAIR_REFUSED : ZCL_DEV_WARM_PAIR_READY;
}

static bool warm_publish_pair(int dest, const char *object, const char *dep,
                              struct warm_stage *obj, struct warm_stage *deps)
{
    /* The proof parent exclusively owns the fresh epoch until Make starts.
     * Publish the object last so interruption leaves a cold compile. */
    if (!warm_absent(dest, dep) || !warm_absent(dest, object) ||
        !warm_stage_publish(dest, deps, dep))
        return false;
    if (warm_stage_publish(dest, obj, object))
        return true;
    if (unlinkat(dest, dep, 0) != 0 && errno != ENOENT)
        fprintf(stderr, "dev-proof-warm: rollback unlinkat failed for %s: %s\n",
                dep, strerror(errno));
    return false;
}
#endif

enum zcl_dev_warm_pair_result zcl_dev_warm_seal_restore_pair_at(
    int store, const uint8_t expected_pk[48], int dest, const char *object,
    const struct zcl_dev_warm_key *key, const struct zcl_dev_warm_companion *dep)
{
#if !defined(_WIN32)
    if (!expected_pk || !warm_key_valid(key) || !warm_dep_valid(dep) ||
        !warm_leaf_valid(object) || !warm_can_publish(dest))
        return ZCL_DEV_WARM_PAIR_REFUSED;
    struct warm_stage obj = {.fd = -1}, deps = {.fd = -1};
    enum zcl_dev_warm_pair_result result = ZCL_DEV_WARM_PAIR_REFUSED;
    if (!warm_restore_stage(store, expected_pk, key, dest, &obj, NULL))
        result = warm_restore_companion(store, expected_pk, dest, &obj, &deps, dep);
    if (result == ZCL_DEV_WARM_PAIR_READY && !warm_publish_pair(dest, object, dep->leaf, &obj, &deps))
        result = ZCL_DEV_WARM_PAIR_REFUSED;
    warm_stage_discard(dest, &obj);
    warm_stage_discard(dest, &deps);
    return result;
#else
    (void)store; (void)expected_pk; (void)dest; (void)object; (void)key; (void)dep;
    return ZCL_DEV_WARM_PAIR_REFUSED;
#endif
}

bool zcl_dev_warm_seal_store_at(int store_dir_fd, const uint8_t sk[96],
                               int src_dir_fd, const char *src_leaf,
                               const struct zcl_dev_warm_key *key,
                               char *why, size_t why_cap)
{
#if !defined(_WIN32)
    if (!warm_key_valid(key))
        return warm_result(why, why_cap, "warm seal requires a nonzero closure");
    if (store_dir_fd < 0 || src_dir_fd < 0 || !sk || !warm_leaf_valid(src_leaf))
        return warm_result(why, why_cap, "missing warm store, secret key or source");
    if (!warm_can_publish(store_dir_fd))
        return warm_result(why, why_cap, "unsafe warm store directory for publication");
    struct warm_stage obj = {.fd = -1};
    const char *failure = warm_capture(store_dir_fd, src_dir_fd, src_leaf, &obj, NULL) ?
        warm_store(store_dir_fd, sk, key, &obj) : "cannot stage source object bytes";
    warm_stage_discard(store_dir_fd, &obj);
    return warm_result(why, why_cap, failure);
#else
    (void)store_dir_fd; (void)sk; (void)src_dir_fd; (void)src_leaf; (void)key;
    return warm_result(why, why_cap, "warm seal requires POSIX file operations");
#endif
}

bool zcl_dev_warm_seal_restore_at(int store_dir_fd, const uint8_t expected_pk[48],
                                 int dest_dir_fd, const char *dest_leaf,
                                 const struct zcl_dev_warm_key *key,
                                 char *why, size_t why_cap)
{
#if !defined(_WIN32)
    static const uint8_t zero[48] = {0};
    if (!expected_pk || warm_equal(expected_pk, zero, sizeof(zero)))
        return warm_result(why, why_cap, "warm seal requires a nonzero public key");
    if (!warm_key_valid(key))
        return warm_result(why, why_cap, "warm seal requires a nonzero closure");
    if (store_dir_fd < 0 || dest_dir_fd < 0 || !warm_leaf_valid(dest_leaf) ||
        strncasecmp(dest_leaf, warm_prefix, sizeof(warm_prefix) - 1) == 0)
        return warm_result(why, why_cap, "missing warm store or destination");
    if (warm_cache_leaf(dest_leaf)) {
        struct stat a, b;
        if (fstat(store_dir_fd, &a) != 0 || fstat(dest_dir_fd, &b) != 0 ||
            (a.st_dev == b.st_dev && a.st_ino == b.st_ino))
            return warm_result(why, why_cap, "reserved destination name");
    }
    const char *failure = warm_restore(store_dir_fd, expected_pk, key,
                                       dest_dir_fd, dest_leaf);
    return warm_result(why, why_cap, failure);
#else
    (void)store_dir_fd; (void)expected_pk; (void)dest_dir_fd; (void)dest_leaf; (void)key;
    return warm_result(why, why_cap, "warm seal requires POSIX file operations");
#endif
}

bool zcl_dev_warm_seal_store(const char *store_dir, const uint8_t sk[96],
                            const struct zcl_dev_warm_key *key,
                            const char *src_obj_path, char *why, size_t why_cap)
{
#if !defined(_WIN32)
    if (!store_dir || !src_obj_path)
        return warm_result(why, why_cap, "missing warm store, secret key or source");
    int store = warm_open_dir(store_dir, strlen(store_dir));
    const char *leaf;
    int source = warm_parent_dir(src_obj_path, &leaf);
    if (store < 0 || source < 0) {
        if (store >= 0) (void)close(store);
        if (source >= 0) (void)close(source);
        return warm_result(why, why_cap, "cannot open warm store or source directory");
    }
    bool ok = zcl_dev_warm_seal_store_at(store, sk, source, leaf, key, why, why_cap);
    (void)close(source);
    (void)close(store);
    return ok;
#else
    (void)store_dir; (void)sk; (void)key; (void)src_obj_path;
    return warm_result(why, why_cap, "warm seal requires POSIX file operations");
#endif
}

bool zcl_dev_warm_seal_restore(const char *store_dir, const uint8_t expected_pk[48],
                              const struct zcl_dev_warm_key *key,
                              const char *dest_obj_path, char *why, size_t why_cap)
{
#if !defined(_WIN32)
    if (!store_dir || !dest_obj_path)
        return warm_result(why, why_cap, "missing warm store or destination");
    int store = warm_open_dir(store_dir, strlen(store_dir));
    const char *leaf;
    if (store < 0)
        return warm_result(why, why_cap, "cannot open warm store directory");
    int dest = warm_dest_dir(dest_obj_path, &leaf, store);
    if (dest < 0) {
        (void)close(store);
        return warm_result(why, why_cap, "unsafe destination directory or reserved destination name");
    }
    bool ok = zcl_dev_warm_seal_restore_at(store, expected_pk, dest, leaf, key, why, why_cap);
    (void)close(dest);
    (void)close(store);
    return ok;
#else
    (void)store_dir; (void)expected_pk; (void)key; (void)dest_obj_path;
    return warm_result(why, why_cap, "warm seal requires POSIX file operations");
#endif
}

static bool tu_overlaps(const void *a, size_t an, const void *b, size_t bn)
{
    if (!a || !an || !b || !bn)
        return false;
    uintptr_t x = (uintptr_t)a;
    uintptr_t y = (uintptr_t)b;
    return x <= y ? y - x < an : x - y < bn;
}

static bool tu_span_valid(const void *p, size_t n)
{
    return !n || (p && n - 1 <= UINTPTR_MAX - (uintptr_t)p);
}

static bool tu_disjoint_span(const void *out, size_t out_bytes,
    const void *in, size_t in_bytes)
{
    if (!in || !in_bytes)
        return true;
    return tu_span_valid(in, in_bytes) &&
        !tu_overlaps(out, out_bytes, in, in_bytes);
}

static bool tu_disjoint_cstr(const void *out, size_t out_bytes, const char *s)
{
    return !s || tu_disjoint_span(out, out_bytes, s, strlen(s) + 1);
}

static bool tu_batch_base_disjoint(const char *store,
    const uint8_t build_system_id[32], const void *items, size_t arr_bytes,
    const enum zcl_dev_warm_tu_status *statuses_out, size_t out_bytes)
{
    if (!tu_span_valid(statuses_out, out_bytes))
        return false;
    return tu_disjoint_span(statuses_out, out_bytes, items, arr_bytes) &&
        tu_disjoint_span(statuses_out, out_bytes, build_system_id, 32) &&
        tu_disjoint_cstr(statuses_out, out_bytes, store);
}

static bool tu_batch_common_valid(const char *store,
    const uint8_t build_system_id[32], const void *items, size_t item_size,
    size_t count, const enum zcl_dev_warm_tu_status *statuses_out)
{
    static const uint8_t zero[32];
    if (!store || !store[0] || !build_system_id ||
        !memcmp(build_system_id, zero, sizeof(zero)))
        return false;
    if (count > ZCL_DEV_WARM_TU_BATCH_MAX || (count && !items))
        return false;
    return !count || !statuses_out ||
        tu_batch_base_disjoint(store, build_system_id, items, count * item_size,
                               statuses_out, count * sizeof(*statuses_out));
}

static bool tu_seal_items_disjoint(
    const struct zcl_dev_warm_tu_seal_item *items, size_t count,
    const enum zcl_dev_warm_tu_status *statuses_out)
{
    if (!count || !statuses_out)
        return true;
    size_t out_bytes = count * sizeof(*statuses_out);
    size_t obs_bytes = zcl_compile_observation_size();
    for (size_t i = 0; i < count; ++i) {
        const struct zcl_action_root_result *c = items[i].compiled;
        if (!tu_disjoint_span(statuses_out, out_bytes,
                              items[i].observation, obs_bytes))
            return false;
        if (!tu_disjoint_span(statuses_out, out_bytes, c, sizeof(*c)))
            return false;
        if (c && !tu_disjoint_span(statuses_out, out_bytes,
                                   c->preimage, c->preimage_len))
            return false;
    }
    return true;
}

static bool tu_restore_unit_disjoint(const struct zcl_dev_warm_tu *u,
    const enum zcl_dev_warm_tu_status *statuses_out, size_t out_bytes)
{
    if (!tu_disjoint_span(statuses_out, out_bytes, u->prior_root, 32) ||
        !tu_disjoint_span(statuses_out, out_bytes, u->action, sizeof(*u->action)))
        return false;
    if (!u->action)
        return true;
    return tu_disjoint_cstr(statuses_out, out_bytes, u->action->root) &&
        tu_disjoint_cstr(statuses_out, out_bytes, u->action->depfile) &&
        tu_disjoint_cstr(statuses_out, out_bytes, u->action->stage_kind);
}

static bool tu_restore_units_disjoint(const struct zcl_dev_warm_tu *units,
    size_t count, const enum zcl_dev_warm_tu_status *statuses_out)
{
    if (!count || !statuses_out)
        return true;
    size_t out_bytes = count * sizeof(*statuses_out);
    for (size_t i = 0; i < count; ++i)
        if (!tu_restore_unit_disjoint(&units[i], statuses_out, out_bytes))
            return false;
    return true;
}

static size_t tu_batch_refused(const void *items, size_t count)
{
    return (!items || !count || count > ZCL_DEV_WARM_TU_BATCH_MAX) ? 1 : count;
}

struct zcl_dev_warm_tu_seal_stats zcl_dev_warm_tu_seal_batch(
    const char *store, const uint8_t build_system_id[32],
    const struct zcl_dev_warm_tu_seal_item *items, size_t count,
    enum zcl_dev_warm_tu_status *statuses_out)
{
    struct zcl_dev_warm_tu_seal_stats stats = {0};
    if (!tu_batch_common_valid(store, build_system_id, items, sizeof(*items),
                               count, statuses_out) ||
        !tu_seal_items_disjoint(items, count, statuses_out))
        return (struct zcl_dev_warm_tu_seal_stats){
            .refused = tu_batch_refused(items, count),
        };
    enum zcl_dev_warm_tu_status local[ZCL_DEV_WARM_TU_BATCH_MAX];
    for (size_t i = 0; i < count; ++i) {
        enum zcl_dev_warm_tu_status s = zcl_dev_warm_tu_seal(
            store, build_system_id, items[i].observation, items[i].compiled);
        local[i] = s;
        if (s == ZCL_DEV_WARM_TU_HIT)
            ++stats.sealed;
        else if (s == ZCL_DEV_WARM_TU_MISS)
            ++stats.skipped;
        else
            ++stats.refused;
    }
    if (statuses_out && count)
        memcpy(statuses_out, local, count * sizeof(*statuses_out));
    return stats;
}

struct zcl_dev_warm_tu_stats zcl_dev_warm_tu_restore_batch(
    const char *store, const uint8_t build_system_id[32],
    const struct zcl_dev_warm_tu *units, size_t count,
    enum zcl_dev_warm_tu_status *statuses_out)
{
    struct zcl_dev_warm_tu_stats stats = {0};
    if (!tu_batch_common_valid(store, build_system_id, units, sizeof(*units),
                               count, statuses_out) ||
        !tu_restore_units_disjoint(units, count, statuses_out))
        return (struct zcl_dev_warm_tu_stats){
            .refused = tu_batch_refused(units, count),
        };
    enum zcl_dev_warm_tu_status local[ZCL_DEV_WARM_TU_BATCH_MAX];
    for (size_t i = 0; i < count; ++i) {
        enum zcl_dev_warm_tu_status s =
            zcl_dev_warm_tu_restore(store, build_system_id, &units[i]);
        local[i] = s;
        if (s == ZCL_DEV_WARM_TU_HIT)
            ++stats.hits;
        else if (s == ZCL_DEV_WARM_TU_MISS)
            ++stats.misses;
        else
            ++stats.refused;
    }
    if (statuses_out && count)
        memcpy(statuses_out, local, count * sizeof(*statuses_out));
    return stats;
}
