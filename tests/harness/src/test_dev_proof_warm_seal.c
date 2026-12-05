/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 * Purpose: verify warm object byte binding, refusal and inode isolation. */

#include "test/test_core.h"

#include "dev_proof_warm_seal.h"

#if !defined(_WIN32)
#include "base/cleanse.h"
#include "base/hex.h"
#include "platform/os_proc.h"
#include "sha3/sha3.h"
#include "slhdsa/slhdsa.h"

#include <fcntl.h>

static const uint8_t object_bytes[] = {0x7f, 'E', 'L', 'F', 0, 0x81, 0xff};
static const uint8_t sentinel[] = "previous destination";

struct warm_rig {
    char root[PATH_MAX - 128];
    char cache[PATH_MAX - 96];
    char source[PATH_MAX], dest[PATH_MAX];
    char object[PATH_MAX], seal[PATH_MAX];
    uint8_t pk[48], sk[96];
    struct zcl_dev_warm_key key;
};

static bool fixture_seed(void *ctx, uint8_t *out, size_t len)
{
    memset(out, *(const uint8_t *)ctx, len);
    return true;
}

static bool put_bytes(const char *path, const uint8_t *bytes, size_t len)
{
    FILE *f = fopen(path, "wb");
    if (!f)
        return false;
    bool ok = fwrite(bytes, 1, len, f) == len;
    return fclose(f) == 0 && ok;
}

static bool has_bytes(const char *path, const uint8_t *expected, size_t len)
{
    uint8_t buf[sizeof(sentinel) + 1];
    FILE *f = fopen(path, "rb");
    if (!f)
        return false;
    size_t got = fread(buf, 1, sizeof(buf), f);
    bool ok = got == len && feof(f) && !ferror(f) &&
              memcmp(buf, expected, len) == 0;
    return fclose(f) == 0 && ok;
}

static bool rig_open(struct warm_rig *r)
{
    test_make_tmpdir(r->root, sizeof(r->root), "dev_proof_warm", "seal");
    (void)snprintf(r->cache, sizeof(r->cache), "%s/cache", r->root);
    (void)snprintf(r->source, sizeof(r->source), "%s/source.o", r->root);
    (void)snprintf(r->dest, sizeof(r->dest), "%s/dest.o", r->root);
    static const uint8_t closure[] = "fixture source/deps/compiler/flags";
    sha3_256(closure, sizeof(closure) - 1, r->key.closure_sha3);
    uint8_t digest[32], seed = 0x29;
    char hex[65];
    sha3_256(object_bytes, sizeof(object_bytes), digest);
    zcl_hex_encode(digest, sizeof(digest), hex);
    (void)snprintf(r->object, sizeof(r->object), "%s/%s.o", r->cache, hex);
    zcl_hex_encode(r->key.closure_sha3, sizeof(r->key.closure_sha3), hex);
    (void)snprintf(r->seal, sizeof(r->seal), "%s/%s.seal", r->cache, hex);
    return mkdir(r->cache, 0700) == 0 &&
           put_bytes(r->source, object_bytes, sizeof(object_bytes)) &&
           put_bytes(r->dest, sentinel, sizeof(sentinel)) &&
           zcl_slhdsa_keygen(ZCL_SLHDSA_SHAKE_192S, fixture_seed, &seed,
                            r->pk, sizeof(r->pk), r->sk, sizeof(r->sk)) ==
               ZCL_SLHDSA_OK;
}

static bool flip_bit(const char *path, off_t offset)
{
    int fd = open(path, O_RDWR | O_CLOEXEC);
    if (fd < 0)
        return false;
    uint8_t byte;
    bool ok = pread(fd, &byte, 1, offset) == 1;
    if (ok) {
        byte ^= 1u;
        ok = pwrite(fd, &byte, 1, offset) == 1;
    }
    return close(fd) == 0 && ok;
}

static bool refuses(const struct warm_rig *r, const uint8_t pk[48],
                    const struct zcl_dev_warm_key *key, const char *reason)
{
    char why[128] = "";
    struct stat before, after;
    return stat(r->dest, &before) == 0 &&
           !zcl_dev_warm_seal_restore(r->cache, pk, key, r->dest, why, sizeof(why)) &&
           strstr(why, reason) && stat(r->dest, &after) == 0 &&
           before.st_ino == after.st_ino && has_bytes(r->dest, sentinel, sizeof(sentinel));
}

static bool bad_entry(const struct warm_rig *r, const char *entry,
                      const char *reason)
{
    char saved[PATH_MAX];
    int n = snprintf(saved, sizeof(saved), "%s/saved", r->cache);
    if (n < 0 || (size_t)n >= sizeof(saved) || rename(entry, saved) != 0)
        return false;
    bool missing = refuses(r, r->pk, &r->key, reason);
    bool symlinked = symlink(saved, entry) == 0 &&
                     refuses(r, r->pk, &r->key, reason);
    (void)unlink(entry);
    bool fifo = mkfifo(entry, 0600) == 0 &&
                refuses(r, r->pk, &r->key, reason);
    (void)unlink(entry);
    bool truncated = put_bytes(entry, object_bytes, 1) &&
                     refuses(r, r->pk, &r->key, reason);
    return rename(saved, entry) == 0 && missing && symlinked && fifo && truncated;
}

static bool bad_source(const struct warm_rig *r)
{
    char other[PATH_MAX], why[128];
    (void)snprintf(other, sizeof(other), "%s/other.o", r->root);
    bool symlinked = symlink(r->object, other) == 0 &&
                     !zcl_dev_warm_seal_store(r->cache, r->sk, &r->key,
                                              other, why, sizeof(why)) &&
                     strstr(why, "source");
    (void)unlink(other);
    bool fifo = mkfifo(other, 0600) == 0 &&
                !zcl_dev_warm_seal_store(r->cache, r->sk, &r->key,
                                         other, why, sizeof(why)) &&
                strstr(why, "source");
    (void)unlink(other);
    return symlinked && fifo;
}

static bool no_stage_files(const char *path)
{
    DIR *dir = opendir(path);
    if (!dir)
        return false;
    bool clean = true;
    struct dirent *entry;
    while ((entry = readdir(dir)) != NULL) {
        if (strncmp(entry->d_name, ".z23-warm-", 10) == 0)
            clean = false;
    }
    return closedir(dir) == 0 && clean;
}

static int warm_checks(void)
{
    int failures = 0;
    struct warm_rig r = {0};
    TEST("warm seal verifies every byte and publishes an independent inode") {
        size_t before, after;
        char why[128];
        struct stat cached, restored;
        ASSERT(rig_open(&r));
        ASSERT(os_proc_open_fd_count(&before));
        ASSERT(zcl_dev_warm_seal_store(r.cache, r.sk, &r.key, r.source, why, sizeof(why)));
        ASSERT(zcl_dev_warm_seal_restore(r.cache, r.pk, &r.key, r.dest, why, sizeof(why)));
        ASSERT(has_bytes(r.dest, object_bytes, sizeof(object_bytes)));
        ASSERT(stat(r.object, &cached) == 0);
        ASSERT(stat(r.dest, &restored) == 0);
        ASSERT(cached.st_ino != restored.st_ino);
        ASSERT(restored.st_nlink == 1);
        ASSERT(flip_bit(r.dest, 0));
        ASSERT(has_bytes(r.object, object_bytes, sizeof(object_bytes)));
        ASSERT(put_bytes(r.dest, sentinel, sizeof(sentinel)));
        ASSERT(!zcl_dev_warm_seal_restore(r.cache, r.pk, &r.key,
                                          r.object, why, sizeof(why)));
        ASSERT(strstr(why, "reserved destination"));
        ASSERT(has_bytes(r.object, object_bytes, sizeof(object_bytes)));
        ASSERT(chmod(r.root, 0777) == 0);
        bool unsafe_refused = refuses(&r, r.pk, &r.key, "unsafe destination");
        ASSERT(chmod(r.root, 0700) == 0);
        ASSERT(unsafe_refused);

        uint8_t wrong_pk[48] = {0};
        struct zcl_dev_warm_key zero_key = {0};
        ASSERT(refuses(&r, wrong_pk, &r.key, "public key"));
        ASSERT(refuses(&r, r.pk, &zero_key, "closure"));
        ASSERT(!zcl_dev_warm_seal_store(r.cache, r.sk, &zero_key, r.source, why, sizeof(why)));
        memcpy(wrong_pk, r.pk, sizeof(wrong_pk));
        wrong_pk[0] ^= 1u;
        ASSERT(refuses(&r, wrong_pk, &r.key, "signature"));

        ASSERT(flip_bit(r.seal, 72));
        ASSERT(refuses(&r, r.pk, &r.key, "signature"));
        ASSERT(flip_bit(r.seal, 72));
        ASSERT(flip_bit(r.object, 0));
        ASSERT(refuses(&r, r.pk, &r.key, "digest"));
        ASSERT(flip_bit(r.object, 0));
        ASSERT(bad_entry(&r, r.seal, "seal"));
        ASSERT(bad_entry(&r, r.object, "object"));
        ASSERT(bad_source(&r));
        ASSERT(no_stage_files(r.root));
        ASSERT(no_stage_files(r.cache));
        ASSERT(os_proc_open_fd_count(&after));
        ASSERT_EQ(after, before);
        PASS();
    }
_test_next:
    memory_cleanse(r.sk, sizeof(r.sk));
    if (r.root[0])
        (void)test_rm_rf_recursive(r.root);
    return failures;
}
#endif

int test_dev_proof_warm_seal(void)
{
#if !defined(_WIN32)
    return warm_checks();
#else
    int failures = 0;
    TEST("warm seal refuses where POSIX file operations are unavailable") {
        struct zcl_dev_warm_key key = {{1}};
        uint8_t pk[48] = {1}, sk[96] = {1};
        char why[128];
        ASSERT(!zcl_dev_warm_seal_store(".", sk, &key, "source.o", why, sizeof(why)));
        ASSERT(strstr(why, "POSIX"));
        ASSERT(!zcl_dev_warm_seal_restore(".", pk, &key, "dest.o", why, sizeof(why)));
        ASSERT(strstr(why, "POSIX"));
        PASS();
    }
_test_next:
    return failures;
#endif
}
