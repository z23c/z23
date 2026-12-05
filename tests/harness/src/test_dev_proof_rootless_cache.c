/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 * Purpose: Verify signed warm-object reuse and verdict checkpoint admission. */
#include "test/test_core.h"
#include "test/verify_contract_fixture.h"
#include "base/hex.h"
#include "dev_proof_observation.h"
#include "dev_proof_rootless_cache.h"
#include "dev_proof_signer.h"
#include "sha3/sha3.h"
#include "util/spawn.h"
#include "vcs/vcs_object.h"

#if !defined(_WIN32)
#include <fcntl.h>

static bool write_fixture(const char *path, const void *bytes, size_t len)
{
    FILE *file = fopen(path, "wb");
    if (!file) return false;
    bool ok = fwrite(bytes, 1, len, file) == len;
    return fclose(file) == 0 && ok;
}

#if defined(__linux__)
static const char source_id[] = "1111111111111111111111111111111111111111111111111111111111111111";
static const char tree_id[] = "2222222222222222222222222222222222222222222222222222222222222222";

static bool same_object(const char *from, const char *to)
{
    struct stat a, b;
    if (stat(from, &a) || stat(to, &b) || b.st_nlink != 1 ||
        (a.st_dev == b.st_dev && a.st_ino == b.st_ino)) return false;
    FILE *file = fopen(to, "rb");
    if (!file) return false;
    char bytes[4];
    bool ok = fread(bytes, 1, sizeof(bytes), file) == 3 && !memcmp(bytes, "obj", 3);
    return fclose(file) == 0 && ok;
}

static bool misses(const struct zcl_dev_rootless_warm_epoch *epoch, const char *dest)
{
    const char *objects[] = {"sample.o"};
    struct zcl_dev_warm_tree_stats stats;
    return zcl_dev_rootless_warm_seed(epoch, objects, 1, &stats, NULL, 0) &&
           stats.missed == 1 && access(dest, F_OK) != 0;
}

static bool warm_mismatches(struct zcl_dev_rootless_warm_epoch epoch, const char *dest)
{
    struct zcl_dev_proof_build_identity_v1 build = *epoch.build;
    epoch.build = &build;
    epoch.id = "epoch-b";
    if (!misses(&epoch, dest)) return false;
    epoch.id = "epoch-a";
    build.flags[0] ^= 1u;
    if (!misses(&epoch, dest)) return false;
    build.flags[0] ^= 1u;
    build.compiler[0] ^= 1u;
    if (!misses(&epoch, dest)) return false;
    build.compiler[0] ^= 1u;
    epoch.source_tree = source_id;
    return misses(&epoch, dest);
}

static bool warm_corrupt(const char *root)
{
    uint8_t digest[32];
    char hex[65], tamper[PATH_MAX];
    sha3_256((const uint8_t *)"obj", 3, digest);
    zcl_hex_encode(digest, sizeof(digest), hex);
    snprintf(tamper, sizeof(tamper), "%s/store/%s.o", root, hex);
    return chmod(tamper, 0600) == 0 && write_fixture(tamper, "bad", 3);
}

static int test_warm(const char *root)
{
    char from[PATH_MAX], to[PATH_MAX], store[PATH_MAX], why[128];
    char a[PATH_MAX], b[PATH_MAX], dep[PATH_MAX], restored_dep[PATH_MAX];
    struct zcl_dev_proof_build_identity_v1 build = {
        .compiler = {3}, .flags = {4}, .environment = {5}, .build_graph = {6}};
    struct zcl_dev_rootless_warm_epoch epoch = {{from, "from"}, "epoch-a", source_id, tree_id, &build};
    struct zcl_dev_warm_tree_stats stats;
    const char *objects[] = {"sample.o"};
    unsigned failures = 0;
    snprintf(from, sizeof(from), "%s/from", root);
    snprintf(to, sizeof(to), "%s/to", root);
    snprintf(store, sizeof(store), "%s/store", root);
    snprintf(a, sizeof(a), "%s/from/sample.o", root);
    snprintf(b, sizeof(b), "%s/to/sample.o", root);
    snprintf(dep, sizeof(dep), "%s/from/sample.d", root);
    snprintf(restored_dep, sizeof(restored_dep), "%s/to/sample.d", root);
    TEST("rootless warm cache verifies independent copies and rejects altered objects") {
        ASSERT(mkdir(from, 0700) == 0 && mkdir(to, 0700) == 0 && mkdir(store, 0700) == 0);
        ASSERT(setenv("ZCL_DEV_PROOF_WARM_STORE", store, 1) == 0);
        ASSERT(write_fixture(a, "obj", 3));
        static const char dependencies[] = "from/sample.o: sample.c\n";
        ASSERT(write_fixture(dep, dependencies, sizeof(dependencies) - 1));
        ASSERT(!zcl_dev_rootless_warm_harvest(&epoch, false, &stats, why, sizeof(why)));
        ASSERT(zcl_dev_rootless_warm_harvest(&epoch, true, &stats, why, sizeof(why)));
        ASSERT(stats.harvested == 1);
        epoch.tree = (struct zcl_dev_warm_tree_epoch){to, "to"};
        ASSERT(zcl_dev_rootless_warm_seed(&epoch, objects, 1, &stats, why, sizeof(why)));
        ASSERT(stats.restored == 1 && same_object(a, b) && unlink(b) == 0);
        ASSERT(unlink(restored_dep) == 0);
        ASSERT(warm_mismatches(epoch, b) && warm_corrupt(root));
        ASSERT(!zcl_dev_rootless_warm_seed(&epoch, objects, 1, &stats, why, sizeof(why)));
        ASSERT(why[0] && access(b, F_OK) != 0);
        PASS();
    }
_test_next:;
    return (int)failures;
}

static int make_unit(const char *root, const char *epoch, const char *mode)
{
    const char *argv[] = {"env", "-u", "MAKEFLAGS", "-u", "MFLAGS", "-u", "MAKEOVERRIDES",
        "make", "--no-print-directory", mode, epoch, "all", NULL};
    char output[4096] = {0};
    int rc = zcl_spawn_capture_merged_in_dir_observed(argv, root, output, sizeof(output),
                                                      10000, NULL);
    if (rc < 0 || rc > 1) fprintf(stderr, "%s\n", output);
    return rc;
}

static bool fixture_stamp(const char *path, time_t sec)
{
    const struct timespec times[2] = {{sec, 0}, {sec, 0}};
    return utimensat(AT_FDCWD, path, times, 0) == 0;
}

static bool write_make_fixture(const char *root, const char *source, const char *header)
{
    static const char makefile[] =
        "all: $(EPOCH)/unit.o\n"
        ".PHONY: all FORCE\n"
        ".SECONDEXPANSION:\n"
        "-include $(EPOCH)/unit.d\n"
        "missing_dep = $$(if $$(wildcard $$(basename $$@).d),,FORCE)\n"
        "$(EPOCH)/%.o: %.c $(missing_dep) | publisher\n"
        "\t$(CC) -I$(CURDIR)/sub/.. -MMD -MP -MF $(@:.o=.d) -MT $@ -c $< -o $@\n"
        "publisher:\n"
        "\t@touch $@\n";
    static const char unit[] = "#include <unit.h>\nint unit(void) { return VALUE; }\n";
    static const char value[] = "#define VALUE 1\n";
    char path[PATH_MAX];
    snprintf(path, sizeof(path), "%s/Makefile", root);
    return write_fixture(path, makefile, sizeof(makefile) - 1) &&
           write_fixture(source, unit, sizeof(unit) - 1) &&
           write_fixture(header, value, sizeof(value) - 1) &&
           fixture_stamp(source, 1000) && fixture_stamp(header, 1000);
}

static bool make_rebuild(const char *root, const char *obj, const char *changed,
                         const char *bytes)
{
    return fixture_stamp(obj, 2000) && write_fixture(changed, bytes, strlen(bytes)) &&
           fixture_stamp(changed, 3000) && make_unit(root, "EPOCH=next", "-q") == 1 &&
           make_unit(root, "EPOCH=next", "-s") == 0 &&
           make_unit(root, "EPOCH=next", "-q") == 0 && fixture_stamp(changed, 1000);
}

static bool make_fixture(const char *project, const char *epoch)
{
    char objects[PATH_MAX], source[PATH_MAX], header[PATH_MAX], fixture_dir[PATH_MAX];
    snprintf(objects, sizeof(objects), "%s/%s", project, epoch);
    snprintf(source, sizeof(source), "%s/unit.c", project);
    snprintf(header, sizeof(header), "%s/unit.h", project);
    snprintf(fixture_dir, sizeof(fixture_dir), "%s/sub", project);
    return mkdir(project, 0700) == 0 && mkdir(objects, 0700) == 0 &&
           mkdir(fixture_dir, 0700) == 0 &&
           write_make_fixture(project, source, header);
}

static bool refuse_missing_prefix(const char *project,
                                  const struct zcl_dev_rootless_warm_epoch *epoch,
                                  const char *obj, const char *dep)
{
    char prefix[PATH_MAX], saved[PATH_MAX];
    snprintf(prefix, sizeof(prefix), "%s/sub", project);
    snprintf(saved, sizeof(saved), "%s/saved-sub", project);
    if (rename(prefix, saved) != 0)
        return false;
    struct zcl_dev_warm_tree_stats stats;
    const char *objects[] = {"unit.o"};
    bool refused = !zcl_dev_rootless_warm_seed(epoch, objects, 1, &stats, NULL, 0) &&
                   access(obj, F_OK) != 0 && access(dep, F_OK) != 0;
    return rename(saved, prefix) == 0 && refused;
}

static int test_warm_make(const char *root)
{
    int failures = 0;
    char prior[PATH_MAX], next[PATH_MAX], donor[PATH_MAX], dest[PATH_MAX];
    char obj[PATH_MAX], dep[PATH_MAX], source[PATH_MAX], header[PATH_MAX], publisher[PATH_MAX];
    snprintf(prior, sizeof(prior), "%s/make-prior", root);
    snprintf(next, sizeof(next), "%s/make-next", root);
    snprintf(donor, sizeof(donor), "%s/make-prior/prior", root);
    snprintf(dest, sizeof(dest), "%s/make-next/next", root);
    snprintf(obj, sizeof(obj), "%s/make-next/next/unit.o", root);
    snprintf(dep, sizeof(dep), "%s/make-next/next/unit.d", root);
    snprintf(source, sizeof(source), "%s/make-next/unit.c", root);
    snprintf(header, sizeof(header), "%s/make-next/unit.h", root);
    snprintf(publisher, sizeof(publisher), "%s/make-next/publisher", root);
    struct zcl_dev_proof_build_identity_v1 build = {.compiler = {1}, .flags = {2}};
    struct zcl_dev_rootless_warm_epoch epoch = {{donor, "prior"}, "make", source_id, tree_id, &build};
    struct zcl_dev_warm_tree_stats stats;
    const char *objects[] = {"unit.o"};
    TEST("Make reuses a warm-seeded unit and rebuilds on source or header edits") {
        ASSERT(make_fixture(prior, "prior") && make_fixture(next, "next"));
        ASSERT(make_unit(prior, "EPOCH=prior", "-s") == 0);
        ASSERT(zcl_dev_rootless_warm_harvest(&epoch, true, &stats, NULL, 0));
        ASSERT_EQ(stats.harvested, 1u);
        epoch.tree = (struct zcl_dev_warm_tree_epoch){dest, "next"};
        ASSERT(refuse_missing_prefix(next, &epoch, obj, dep));
        ASSERT(zcl_dev_rootless_warm_seed(&epoch, objects, 1, &stats, NULL, 0));
        ASSERT_EQ(stats.restored, 1u);
        ASSERT(write_fixture(publisher, "", 0));
        ASSERT_EQ(make_unit(next, "EPOCH=next", "-q"), 0);
        ASSERT(fixture_stamp(obj, 2000) && fixture_stamp(publisher, 2500));
        ASSERT_EQ(make_unit(next, "EPOCH=next", "-q"), 0);
        ASSERT(make_rebuild(next, obj, source,
                            "#include <unit.h>\nint unit(void) { return VALUE + 1; }\n"));
        ASSERT(make_rebuild(next, obj, header, "#define VALUE 2\n"));
        ASSERT(unlink(dep) == 0);
        ASSERT_EQ(make_unit(next, "EPOCH=next", "-q"), 1);
        ASSERT_EQ(make_unit(next, "EPOCH=next", "-s"), 0);
        PASS();
    }
_test_next:
    return failures;
}

#endif

static bool cache_trust_fixture(const char *root, const char *keydir, const char *objects,
    const uint8_t key[32], uint8_t leaf[32], uint8_t next[32])
{
    char verifier[PATH_MAX], pin[PATH_MAX], allow[PATH_MAX], hex[65];
    uint8_t pub[32], sig[64];
    snprintf(verifier, sizeof(verifier), "%s/verifier", root);
    snprintf(pin, sizeof(pin), "%s/verifier.pub", keydir);
    bool signed_leaf = mkdir(verifier, 0700) == 0 && setenv("XDG_STATE_HOME", verifier, 1) == 0 &&
        zcl_dev_observation_record(objects, key, "sample", ZCL_DEV_VERDICT_LEAF_PASS, 1, leaf, NULL, 0) &&
        zcl_dev_observation_record(objects, key, "sample", ZCL_DEV_VERDICT_LEAF_PASS, 2, next, NULL, 0) &&
        zcl_dev_proof_signer_sign((const uint8_t *)"v", 1, pub, sig, NULL);
    if (setenv("XDG_STATE_HOME", root, 1) != 0 || !signed_leaf) return false;
    zcl_hex_encode(pub, sizeof(pub), hex);
    hex[64] = '\n';
    return zcl_dev_proof_signer_paths(NULL, 0, allow, sizeof(allow)) &&
        write_fixture(allow, hex, sizeof(hex)) && chmod(allow, 0600) == 0 &&
        write_fixture(pin, hex, sizeof(hex)) && chmod(pin, 0600) == 0 &&
        setenv("ZCL_TEST_VERIFY_ATTEST_PUBKEY", pin, 1) == 0;
}

static int cache_test_mmr(const char *root)
{
    char dir[PATH_MAX], pair[PATH_MAX], path[PATH_MAX], why[128], keydir[PATH_MAX] = {0};
    const uint8_t key[32] = {13};
    uint8_t leaf[32], next[32];
    struct zcl_dev_rootless_vmmr_pin pin, got;
    struct zcl_dev_vmmr_adopt adopted;
    unsigned admissible;
    unsigned failures = 0;
    snprintf(dir, sizeof(dir), "%s/mmr", root);
    snprintf(pair, sizeof(pair), "%s/pair", root);
    TEST("rootless verdict pin is monotonic and admission fails closed on tamper") {
        ASSERT(mkdir(dir, 0700) == 0 && mkdir(pair, 0700) == 0 && vcs_object_store_init(pair));
        ASSERT(test_vs_key_root_make(keydir) && cache_trust_fixture(root, keydir, pair, key, leaf, next));
        char closure[65], hex[65], log[512], next_hex[65], audit_hex[65], audit_log[256];
        const char line[] = "OBSERVATION group=sample verdict=PASS key=%s root=%s\n";
        zcl_hex_encode(key, sizeof(key), closure);
        zcl_hex_encode(leaf, sizeof(leaf), hex);
        zcl_hex_encode(next, sizeof(next), next_hex);
        int offset = snprintf(log, sizeof(log), line, closure, hex);
        ASSERT(offset > 0 && (size_t)offset < sizeof(log));
        snprintf(log + offset, sizeof(log) - (size_t)offset, line, closure, next_hex);
        uint8_t audit[32];
        ASSERT(zcl_dev_observation_record(pair, key, "sample", ZCL_DEV_VERDICT_LEAF_PASS,
                                         1, audit, why, sizeof(why)));
        zcl_hex_encode(audit, sizeof(audit), audit_hex);
        snprintf(audit_log, sizeof(audit_log), line, closure, audit_hex);
        ASSERT(setenv(ZCL_DEV_VMMR_ENV, dir, 1) == 0);
        ASSERT(!zcl_dev_rootless_vmmr_record(dir, pair, audit_log, strlen(audit_log),
                                            &adopted, &admissible, why, sizeof(why)));
        ASSERT(admissible == 0 && !strcmp(why, "verdict_extension_not_verifier_signed"));
        ASSERT(!zcl_dev_rootless_vmmr_admit_group(dir, "sample", key, why, sizeof(why)));
        ASSERT(zcl_dev_rootless_vmmr_record(dir, pair, log, strlen(log), &adopted,
                                          &admissible, why, sizeof(why)));
        ASSERT(admissible == 1 && adopted.adopted == 2);
        pin.leaf_count = adopted.leaf_count;
        memcpy(pin.root, adopted.head_root, 32);
        ASSERT(zcl_dev_rootless_vmmr_pin_write(dir, &pin, why, sizeof(why)));
        ASSERT(zcl_dev_rootless_vmmr_pin_read(dir, &got, why, sizeof(why)));
        ASSERT(pin.leaf_count == got.leaf_count && !memcmp(pin.root, got.root, 32));
        got.leaf_count = 1;
        ASSERT(!zcl_dev_rootless_vmmr_pin_write(dir, &got, why, sizeof(why)));
        ASSERT(!strcmp(why, "verdict_pin_rollback"));
        ASSERT(zcl_dev_rootless_vmmr_admit_group(dir, "sample", key, why, sizeof(why)));
        snprintf(path, sizeof(path), "%s/mmr/%s", root, ZCL_DEV_ROOTLESS_VMMR_PIN);
        int fd = open(path, O_WRONLY | O_CLOEXEC);
        unsigned char flipped = (unsigned char)(pin.root[0] ^ 1u);
        ASSERT(fd >= 0 && pwrite(fd, &flipped, 1, 0) == 1 && close(fd) == 0);
        ASSERT(!zcl_dev_rootless_vmmr_admit_group(dir, "sample", key, why, sizeof(why)));
        fd = open(path, O_WRONLY | O_CLOEXEC);
        ASSERT(fd >= 0 && pwrite(fd, pin.root, 1, 0) == 1 && close(fd) == 0);
        snprintf(path, sizeof(path), "%s/mmr/objects/.zvcs/objects/%.2s/%s", root, hex, hex + 2);
        ASSERT(chmod(path, 0600) == 0 && write_fixture(path, "bad", 3));
        ASSERT(!zcl_dev_rootless_vmmr_admit_group(dir, "sample", key, why, sizeof(why)));
        PASS();
    }
_test_next:;
    (void)unsetenv(ZCL_DEV_VMMR_ENV);
    (void)unsetenv("ZCL_TEST_VERIFY_ATTEST_PUBKEY");
    if (keydir[0]) (void)test_rm_rf_recursive(keydir);
    return (int)failures;
}
#endif

int test_dev_proof_rootless_cache(void)
{
#if !defined(_WIN32)
    char root[PATH_MAX - 150];
    test_make_tmpdir(root, sizeof(root), "rootless_cache", "roundtrip");
    if (!root[0] || setenv("XDG_STATE_HOME", root, 1) != 0) return 1;
    int failures = 0;
#if defined(__linux__)
    failures += test_warm(root);
    failures += test_warm_make(root);
#endif
    failures += cache_test_mmr(root);
    (void)unsetenv("ZCL_DEV_PROOF_WARM_STORE");
    (void)unsetenv("XDG_STATE_HOME");
    (void)test_rm_rf_recursive(root);
    return failures;
#else
    return 0;
#endif
}
