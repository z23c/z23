/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 * Purpose: prove warm epoch tree round trips and fail-closed cache refusal. */

#include "test/test_core.h"

#include "dev_proof_warm_tree.h"

#include "sha3/sha3.h"

static const uint8_t tree_hash[32] = {1, 2, 3, 4};

static bool key_rejects_paths(void)
{
    struct zcl_dev_warm_key key;
    const char *bad[] = {"", "/a.o", ".", "..", "../a.o", "x/../a.o",
                         "a.o/", "\\", "a//b.o"};
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); ++i) {
        if (zcl_dev_warm_tree_compute_key("epoch", bad[i], tree_hash, &key))
            return false;
    }
    return true;
}

static bool key_checks(void)
{
    struct zcl_dev_warm_key a, b;
    uint8_t zero[32] = {0};
    return zcl_dev_warm_tree_compute_key("epoch", "nested/a.o", tree_hash, &a) &&
           zcl_dev_warm_tree_compute_key("epoch", "nested/a.o", tree_hash, &b) &&
           memcmp(&a, &b, sizeof(a)) == 0 &&
           zcl_dev_warm_tree_compute_key("epoch", "nested/b.o", tree_hash, &b) &&
           memcmp(&a, &b, sizeof(a)) != 0 && key_rejects_paths() &&
           !zcl_dev_warm_tree_compute_key("", "a.o", tree_hash, &b) &&
           !zcl_dev_warm_tree_compute_key("epoch", "a.o", zero, &b) &&
           !zcl_dev_warm_tree_compute_key("epoch", "a.o", tree_hash, NULL);
}

#if !defined(_WIN32)
#include "base/cleanse.h"
#include "base/hex.h"
#include "platform/os_proc.h"
#include "slhdsa/slhdsa.h"

#include <fcntl.h>

static const uint8_t top_bytes[] = {0x7f, 'E', 'L', 'F', 0, 0x51};
static const uint8_t nested_bytes[] = {0x7f, 'E', 'L', 'F', 1, 0x92, 0xff};
static const char top_dep[] = "source/top.o: top.c h.h\nh.h:\n";
static const char nested_dep[] = "source/nested/deep/nested.o: nested.c\n";

struct tree_rig {
    char root[PATH_MAX - 128], cache[PATH_MAX - 96];
    char source[PATH_MAX], dest[PATH_MAX], linked[PATH_MAX];
    uint8_t pk[48], sk[96];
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
    uint8_t buf[128];
    FILE *f = fopen(path, "rb");
    if (!f || len > sizeof(buf))
        return false;
    bool ok = fread(buf, 1, sizeof(buf), f) == len && feof(f) &&
              memcmp(buf, expected, len) == 0;
    return fclose(f) == 0 && ok;
}

static bool put_depfiles(const struct tree_rig *r)
{
    char path[PATH_MAX];
    (void)snprintf(path, sizeof(path), "%s/top.d", r->source);
    if (!put_bytes(path, (const uint8_t *)top_dep, sizeof(top_dep) - 1))
        return false;
    (void)snprintf(path, sizeof(path), "%s/nested/deep/nested.d", r->source);
    return put_bytes(path, (const uint8_t *)nested_dep, sizeof(nested_dep) - 1);
}

static bool rig_open(struct tree_rig *r)
{
    test_make_tmpdir(r->root, sizeof(r->root), "dev_proof_warm", "tree");
    (void)snprintf(r->cache, sizeof(r->cache), "%s/cache", r->root);
    (void)snprintf(r->source, sizeof(r->source), "%s/source", r->root);
    (void)snprintf(r->dest, sizeof(r->dest), "%s/dest", r->root);
    (void)snprintf(r->linked, sizeof(r->linked), "%s/linked", r->root);
    char path[PATH_MAX];
    uint8_t seed = 0x43;
    return mkdir(r->cache, 0700) == 0 && mkdir(r->source, 0700) == 0 &&
           mkdir(r->dest, 0700) == 0 &&
           snprintf(path, sizeof(path), "%s/nested", r->source) >= 0 &&
           mkdir(path, 0700) == 0 &&
           snprintf(path, sizeof(path), "%s/nested/deep", r->source) >= 0 &&
           mkdir(path, 0700) == 0 &&
           snprintf(path, sizeof(path), "%s/top.o", r->source) >= 0 &&
           put_bytes(path, top_bytes, sizeof(top_bytes)) &&
           snprintf(path, sizeof(path), "%s/nested/deep/nested.o", r->source) >= 0 &&
           put_bytes(path, nested_bytes, sizeof(nested_bytes)) &&
           put_depfiles(r) &&
           snprintf(path, sizeof(path), "%s/notes.txt", r->source) >= 0 &&
           put_bytes(path, top_bytes, sizeof(top_bytes)) &&
           zcl_slhdsa_keygen(ZCL_SLHDSA_SHAKE_192S, fixture_seed, &seed,
                            r->pk, sizeof(r->pk), r->sk, sizeof(r->sk)) == ZCL_SLHDSA_OK;
}

static void cache_object(const struct tree_rig *r, const uint8_t *bytes, size_t len,
                         char out[PATH_MAX])
{
    uint8_t digest[32];
    char hex[65];
    sha3_256(bytes, len, digest);
    zcl_hex_encode(digest, sizeof(digest), hex);
    (void)snprintf(out, PATH_MAX, "%s/%s.o", r->cache, hex);
}

static bool flip_bit(const char *path)
{
    int fd = open(path, O_RDWR | O_CLOEXEC);
    if (fd < 0)
        return false;
    uint8_t byte;
    bool ok = pread(fd, &byte, 1, 0) == 1;
    if (ok) {
        byte ^= 1u;
        ok = pwrite(fd, &byte, 1, 0) == 1;
    }
    return close(fd) == 0 && ok;
}

static bool refuse_one(const struct tree_rig *r)
{
    const char *one[] = {"top.o"};
    struct zcl_dev_warm_tree_stats stats;
    char why[256];
    return !zcl_dev_warm_tree_seed(r->cache, r->pk, (struct zcl_dev_warm_tree_epoch){r->dest, "dest"}, "epoch", tree_hash,
                                  one, 1, &stats, why, sizeof(why)) &&
           stats.restored == 0 && stats.missed == 0 && *why;
}

static void cache_seal_path(const struct tree_rig *r, const struct zcl_dev_warm_key *key,
                            char out[PATH_MAX])
{
    char hex[65];
    zcl_hex_encode(key->closure_sha3, 32, hex);
    (void)snprintf(out, PATH_MAX, "%s/%s.seal", r->cache, hex);
}

static bool paired_dep_key(struct zcl_dev_warm_key *key)
{
    struct zcl_dev_warm_key dep;
    uint8_t inputs[64];
    if (!zcl_dev_warm_tree_compute_key("epoch", "top.d", tree_hash, &dep))
        return false;
    memcpy(inputs, dep.closure_sha3, 32);
    sha3_256(top_bytes, sizeof(top_bytes), inputs + 32);
    sha3_256(inputs, sizeof(inputs), key->closure_sha3);
    return true;
}

static bool cache_entry_refusals(const struct tree_rig *r)
{
    char seal[PATH_MAX], object[PATH_MAX], saved[PATH_MAX];
    struct zcl_dev_warm_key key;
    if (!zcl_dev_warm_tree_compute_key("epoch", "top.o", tree_hash, &key))
        return false;
    cache_seal_path(r, &key, seal);
    cache_object(r, top_bytes, sizeof(top_bytes), object);
    (void)snprintf(saved, sizeof(saved), "%s/saved-seal", r->cache);
    if (rename(seal, saved) != 0 || symlink(saved, seal) != 0)
        return false;
    bool symlink_refused = refuse_one(r);
    if (unlink(seal) != 0 || rename(saved, seal) != 0)
        return false;
    (void)snprintf(saved, sizeof(saved), "%s/saved-object", r->cache);
    if (rename(object, saved) != 0)
        return false;
    bool missing_refused = refuse_one(r);
    return rename(saved, object) == 0 && symlink_refused && missing_refused;
}

static bool dep_entry_refusals(const struct tree_rig *r)
{
    static const char normalized[] = "@/top.o: top.c h.h\nh.h:\n";
    static const char unsafe[] = "@/top.o: ../escape.h\n";
    char seal[PATH_MAX], bytes[PATH_MAX], path[PATH_MAX], object[PATH_MAX];
    struct zcl_dev_warm_key key;
    if (!paired_dep_key(&key))
        return false;
    cache_seal_path(r, &key, seal);
    cache_object(r, (const uint8_t *)normalized, sizeof(normalized) - 1, bytes);
    (void)snprintf(path, sizeof(path), "%s/top.d", r->dest);
    (void)snprintf(object, sizeof(object), "%s/top.o", r->dest);
    if (!flip_bit(seal) || !refuse_one(r) || !flip_bit(seal) ||
        !flip_bit(bytes) || !refuse_one(r) || !flip_bit(bytes))
        return false;
    char input[PATH_MAX];
    (void)snprintf(input, sizeof(input), "%s/invalid.d", r->root);
    return put_bytes(input, (const uint8_t *)unsafe, sizeof(unsafe) - 1) &&
           zcl_dev_warm_seal_store(r->cache, r->sk, &key, input, NULL, 0) &&
           refuse_one(r) && access(path, F_OK) != 0 && access(object, F_OK) != 0;
}

static bool legacy_entry_misses(const struct tree_rig *r)
{
    char path[PATH_MAX];
    /* Publish an individually valid replacement .o with a different digest.
     * The existing signed companion for top.o must never satisfy it. */
    (void)snprintf(path, sizeof(path), "%s/nested/deep/nested.o", r->source);
    const char *one[] = {"top.o"};
    struct zcl_dev_warm_key key;
    struct zcl_dev_warm_tree_stats stats;
    const struct zcl_dev_warm_tree_epoch dest = {r->dest, "dest"};
    return zcl_dev_warm_tree_compute_key("epoch", one[0], tree_hash, &key) &&
           zcl_dev_warm_seal_store(r->cache, r->sk, &key, path, NULL, 0) &&
           zcl_dev_warm_tree_seed(r->cache, r->pk, dest, "epoch", tree_hash, one, 1,
                                  &stats, NULL, 0) &&
           stats.restored == 0 && stats.missed == 1;
}

static bool source_entry_refusals(const struct tree_rig *r)
{
    char path[PATH_MAX], target[PATH_MAX], why[256];
    struct zcl_dev_warm_tree_stats stats;
    (void)snprintf(path, sizeof(path), "%s/bad.o", r->source);
    (void)snprintf(target, sizeof(target), "%s/top.o", r->source);
    if (symlink(target, path) != 0)
        return false;
    bool symlinked = !zcl_dev_warm_tree_harvest(r->cache, r->sk, (struct zcl_dev_warm_tree_epoch){r->source, "source"}, "epoch",
                                               tree_hash, &stats, why, sizeof(why));
    if (unlink(path) != 0 || mkfifo(path, 0600) != 0)
        return false;
    bool fifo = !zcl_dev_warm_tree_harvest(r->cache, r->sk, (struct zcl_dev_warm_tree_epoch){r->source, "source"}, "epoch",
                                          tree_hash, &stats, why, sizeof(why));
    return unlink(path) == 0 && symlinked && fifo;
}

static bool invalid_empty_calls(const struct tree_rig *r)
{
    uint8_t zero_sk[96] = {0}, zero_pk[48] = {0}, zero_hash[32] = {0};
    struct zcl_dev_warm_tree_stats stats;
    char why[128];
    return !zcl_dev_warm_tree_harvest(r->cache, r->sk, (struct zcl_dev_warm_tree_epoch){r->source, "source"}, "", tree_hash,
                                     &stats, why, sizeof(why)) &&
           !zcl_dev_warm_tree_harvest(r->cache, zero_sk, (struct zcl_dev_warm_tree_epoch){r->source, "source"}, "epoch", tree_hash,
                                     &stats, why, sizeof(why)) &&
           !zcl_dev_warm_tree_harvest(r->cache, r->sk, (struct zcl_dev_warm_tree_epoch){r->source, "source"}, "epoch", zero_hash,
                                     &stats, why, sizeof(why)) &&
           !zcl_dev_warm_tree_seed(r->cache, zero_pk, (struct zcl_dev_warm_tree_epoch){r->dest, "dest"}, "epoch", tree_hash,
                                  NULL, 0, &stats, why, sizeof(why)) &&
           !zcl_dev_warm_tree_seed(r->cache, r->pk, (struct zcl_dev_warm_tree_epoch){r->dest, "dest"}, "epoch", zero_hash,
                                  NULL, 0, &stats, why, sizeof(why)) &&
           !zcl_dev_warm_tree_seed(r->cache, r->pk, (struct zcl_dev_warm_tree_epoch){r->dest, "dest"}, "", tree_hash,
                                  NULL, 0, &stats, why, sizeof(why));
}

static int tree_checks(void)
{
    int failures = 0;
    struct tree_rig r = {0};
    TEST("warm tree round trips independent inodes and refuses unsafe cache entries") {
        size_t before, after;
        char why[256], path[PATH_MAX], other[PATH_MAX], cached[PATH_MAX];
        const char *paths[] = {"top.o", "nested/deep/nested.o", "absent.o"};
        const char *one[] = {"top.o"};
        struct zcl_dev_warm_tree_stats stats;
        ASSERT(key_checks());
        ASSERT(rig_open(&r));
        const struct zcl_dev_warm_tree_epoch source = {r.source, "source"};
        const struct zcl_dev_warm_tree_epoch dest = {r.dest, "dest"};
        ASSERT(os_proc_open_fd_count(&before));
        bool harvested = zcl_dev_warm_tree_harvest(r.cache, r.sk, source, "epoch", tree_hash,
                                                  &stats, why, sizeof(why));
        if (!harvested)
            fprintf(stderr, "warm harvest refused: %s\n", why);
        ASSERT(harvested);
        ASSERT_EQ(stats.harvested, 2u);
        ASSERT_EQ(stats.skipped, 1u);
        bool seeded = zcl_dev_warm_tree_seed(r.cache, r.pk, dest, "epoch", tree_hash,
                                            paths, 3, &stats, why, sizeof(why));
        if (!seeded)
            fprintf(stderr, "warm seed refused: %s (restored=%zu missed=%zu)\n",
                    why, stats.restored, stats.missed);
        ASSERT(seeded);
        ASSERT_EQ(stats.restored, 2u);
        ASSERT_EQ(stats.missed, 1u);
        snprintf(path, sizeof(path), "%s/top.o", r.dest);
        (void)snprintf(other, sizeof(other), "%s/nested/deep/nested.o", r.dest);
        ASSERT(has_bytes(path, top_bytes, sizeof(top_bytes)));
        ASSERT(has_bytes(other, nested_bytes, sizeof(nested_bytes)));
        struct stat restored, stored;
        cache_object(&r, top_bytes, sizeof(top_bytes), cached);
        ASSERT(stat(path, &restored) == 0 && stat(cached, &stored) == 0);
        ASSERT(restored.st_nlink == 1 && stored.st_nlink == 1);
        ASSERT(restored.st_dev != stored.st_dev || restored.st_ino != stored.st_ino);
        ASSERT(flip_bit(path));
        ASSERT(has_bytes(cached, top_bytes, sizeof(top_bytes)));
        ASSERT(unlink(path) == 0);
        (void)snprintf(path, sizeof(path), "%s/top.d", r.dest);
        (void)snprintf(other, sizeof(other), "%s/top.d", r.source);
        static const char expected[] = "dest/top.o: top.c h.h\nh.h:\n";
        ASSERT(has_bytes(path, (const uint8_t *)expected, sizeof(expected) - 1));
        ASSERT(stat(path, &restored) == 0 && stat(other, &stored) == 0);
        ASSERT(restored.st_nlink == 1 && stored.st_nlink == 1);
        ASSERT(restored.st_dev != stored.st_dev || restored.st_ino != stored.st_ino);
        ASSERT(unlink(path) == 0);

        ASSERT(flip_bit(cached));
        ASSERT(!zcl_dev_warm_tree_seed(r.cache, r.pk, dest, "epoch", tree_hash,
                                      one, 1, &stats, why, sizeof(why)));
        ASSERT(strstr(why, "restore_refused"));
        ASSERT(flip_bit(cached));
        uint8_t wrong_pk[48];
        memcpy(wrong_pk, r.pk, sizeof(wrong_pk));
        wrong_pk[0] ^= 1u;
        ASSERT(!zcl_dev_warm_tree_seed(r.cache, wrong_pk, dest, "epoch", tree_hash,
                                      one, 1, &stats, why, sizeof(why)));
        const char *evil[] = {"../evil.o"};
        ASSERT(!zcl_dev_warm_tree_seed(r.cache, r.pk, dest, "epoch", tree_hash,
                                      evil, 1, &stats, why, sizeof(why)));
        ASSERT(strstr(why, "unsafe_relative_path"));
        ASSERT(cache_entry_refusals(&r));
        ASSERT(dep_entry_refusals(&r));
        ASSERT(legacy_entry_misses(&r));
        ASSERT(source_entry_refusals(&r));
        ASSERT(invalid_empty_calls(&r));
        ASSERT(symlink(r.source, r.linked) == 0);
        ASSERT(!zcl_dev_warm_tree_harvest(r.cache, r.sk, (struct zcl_dev_warm_tree_epoch){r.linked, "source"}, "epoch", tree_hash,
                                         &stats, why, sizeof(why)));
        ASSERT(strstr(why, "epoch_open_failed"));
        (void)snprintf(path, sizeof(path), "%s/", r.linked);
        ASSERT(!zcl_dev_warm_tree_harvest(r.cache, r.sk, (struct zcl_dev_warm_tree_epoch){path, "source"}, "epoch", tree_hash,
                                         &stats, why, sizeof(why)));
        ASSERT(strstr(why, "epoch_open_failed"));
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

int test_dev_proof_warm_tree(void)
{
#if !defined(_WIN32)
    return tree_checks();
#else
    int failures = 0;
    TEST("warm tree derives keys and refuses POSIX tree operations on Win32") {
        struct zcl_dev_warm_tree_stats stats;
        uint8_t pk[48] = {1}, sk[96] = {1};
        const char *paths[] = {"a.o"};
        char why[128];
        ASSERT(key_checks());
        ASSERT(!zcl_dev_warm_tree_harvest(".", sk, (struct zcl_dev_warm_tree_epoch){".", NULL}, "epoch", tree_hash,
                                         &stats, why, sizeof(why)));
        ASSERT(strcmp(why, "warm_tree_unsupported_win32") == 0);
        ASSERT(!zcl_dev_warm_tree_seed(".", pk, (struct zcl_dev_warm_tree_epoch){".", NULL}, "epoch", tree_hash, paths, 1,
                                      &stats, why, sizeof(why)));
        ASSERT(strcmp(why, "warm_tree_unsupported_win32") == 0);
        PASS();
    }
_test_next:
    return failures;
#endif
}
