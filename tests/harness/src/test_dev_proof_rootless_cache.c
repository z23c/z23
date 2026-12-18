/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 * Purpose: Verify signed warm-object reuse and verdict checkpoint admission. */
#if defined(__linux__) && !defined(_XOPEN_SOURCE)
#define _XOPEN_SOURCE 700
#endif
#include "test/test_core.h"
#include "test/verify_contract_fixture.h"
#include "base/hex.h"
#include "dev_proof.h"
#include "dev_proof_observation.h"
#include "dev_proof_rootless_cache.h"
#include "dev_proof_rootless_confinement.h"
#include "dev_proof_signer.h"
#include "dev_proof_warm_tu_index.h"
#include "devloop.h"
#include "sha3/sha3.h"
#include "util/spawn.h"
#include "vcs/vcs_object.h"
#if defined(__linux__)
#include <dirent.h>
#include <fcntl.h>
#include <sys/wait.h>
#endif

static bool epoch_parse_fixture(const char *text, bool expected)
{
    FILE *file = tmpfile();
    if (!file) return false;
    size_t len = strlen(text);
    bool ok = fwrite(text, 1, len, file) == len && fseek(file, 0, SEEK_SET) == 0 &&
        zcl_dev_warm_tu_parse_depfile(file, "/work", "epoch/a.o", "a.c") == expected;
    return fclose(file) == 0 && ok;
}

static int test_epoch_depfile(void)
{
    unsigned failures = 0;
    TEST("epoch Make depfile parser accepts continuations and refuses unsafe rules") {
        ASSERT(epoch_parse_fixture("epoch/a.o: /work/a.c \\\n"
                                   "  include/my\\ header.h\n"
                                   "include/my\\ header.h:\n", true));
        ASSERT(epoch_parse_fixture("epoch/a.o: a.c ../escape.h\n", false));
        ASSERT(epoch_parse_fixture("epoch/a.o: a.c /work-other/header.h\n", false));
        ASSERT(epoch_parse_fixture("epoch/a.o: a.c lib/../header.h\n", false));
        ASSERT(epoch_parse_fixture("epoch/a.o: a.c header\\q.h\n", false));
        ASSERT(epoch_parse_fixture("epoch/a.o: a.c\nother.o: b.c\n", false));
        ASSERT(epoch_parse_fixture("epoch/a.o: a.c\n\theader.h:\n", false));
        ASSERT(epoch_parse_fixture("epoch/a.o: a.c\n.DEFAULT:\n", false));
        ASSERT(epoch_parse_fixture("epoch/b.o: a.c\n", false));
        ASSERT(epoch_parse_fixture("epoch/a.o: b.c a.c\n", false));
        PASS();
    }
_test_next:
    return (int)failures;
}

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

static int test_warm_tu_build_system_id(void)
{
    unsigned failures = 0;
    struct zcl_dev_proof_build_identity_v1 build = {
        .compiler = {3}, .flags = {4}, .environment = {5}, .build_graph = {6}};
    struct zcl_dev_proof_build_identity_v1 copy = build;
    uint8_t first[32], again[32], changed[32];
    TEST("per-TU warm build-system id is deterministic and binds compiler and flags") {
        ASSERT(zcl_dev_rootless_warm_build_system_id(&build, first));
        ASSERT(zcl_dev_rootless_warm_build_system_id(&copy, again));
        ASSERT(memcmp(first, again, sizeof(first)) == 0);
        copy.compiler[0] ^= 1u;
        ASSERT(zcl_dev_rootless_warm_build_system_id(&copy, changed));
        ASSERT(memcmp(first, changed, sizeof(first)) != 0);
        copy = build;
        copy.flags[0] ^= 1u;
        ASSERT(zcl_dev_rootless_warm_build_system_id(&copy, changed));
        ASSERT(memcmp(first, changed, sizeof(first)) != 0);
        ASSERT(!zcl_dev_rootless_warm_build_system_id(NULL, changed));
        PASS();
    }
_test_next:
    return (int)failures;
}

struct tu_fixture {
    struct zcl_compile_observation *observation;
    struct zcl_action_root_result compiled;
    struct zcl_action_root_request replay;
    char object[PATH_MAX], dep[PATH_MAX];
    uint8_t digest[2][32];
};

static bool tu_fixture_compile_flags(const char *cwd, const char *source, const char *stem,
    const char *const *flags, size_t flag_count, struct tu_fixture *f)
{
    char compiler[PATH_MAX], object[128], dep[128];
    const char *cc = getenv("CC");
    /* The test Makefile exports "zcc /path/to/clang". Observe the real
     * driver, as a compile-cache wrapper cannot provide driver facts. */
    const char *driver = cc ? strrchr(cc, ' ') : NULL;
    if (driver) cc = driver + 1;
    if (!cc || cc[0] != '/') cc = "/usr/bin/cc";
    if (!realpath(cc, compiler)) return false;
    snprintf(object, sizeof(object), "%s.o", stem);
    snprintf(dep, sizeof(dep), "%s.d", stem);
    snprintf(f->object, sizeof(f->object), "%s/%s", cwd, object);
    snprintf(f->dep, sizeof(f->dep), "%s/%s", cwd, dep);
    const char *argv[16] = {
        compiler, "-std=c23", "-I", "early", "-I", "late",
        "-MD", "-c", source, "-o", object, "-MF", dep,
    };
    size_t argc = 13;
    if (flag_count > sizeof(argv) / sizeof(argv[0]) - argc) return false;
    for (size_t i = 0; i < flag_count; ++i) argv[argc++] = flags[i];
    struct zcl_action_root_result diagnostic;
    if (!zcl_compile_observation_begin(cwd, argv, argc, dep, &f->observation, &diagnostic)) {
        fprintf(stderr, "warm TU begin %s: %s %s\n", source, diagnostic.miss, diagnostic.why);
        return false;
    }
    char output[4096] = {0};
    const char *command[ZCL_ACTION_ROOT_CHILD_ENV_MAX + 32] = {"/usr/bin/env", "-i"};
    size_t n = 2;
    const char *const *env = zcl_compile_observation_env(f->observation);
    for (size_t i = 0; env[i]; ++i) command[n++] = env[i];
    const char *const *args = zcl_compile_observation_argv(f->observation);
    for (size_t i = 0; args[i]; ++i) command[n++] = args[i];
    command[n] = NULL;
    int rc = zcl_spawn_capture_merged_in_dir_observed(command, cwd, output,
                                                       sizeof(output), 10000, NULL);
    if (!zcl_compile_observation_finish(f->observation, rc == 0, &f->compiled)) {
        fprintf(stderr, "warm TU compile %s: %s %s\n%s\n",
                f->object, f->compiled.miss, f->compiled.why, output);
        return false;
    }
    f->replay = *zcl_compile_observation_request(f->observation);
    f->replay.compile_t0 = (struct zcl_action_root_t0){0};
    return zcl_action_root_file_sha3(f->object, f->digest[0]) &&
        zcl_action_root_file_sha3(f->dep, f->digest[1]);
}

static bool tu_fixture_compile(const char *cwd, const char *source, const char *stem,
                               struct tu_fixture *f)
{
    return tu_fixture_compile_flags(cwd, source, stem, NULL, 0, f);
}

static bool tu_write_fixture(const char *cwd, const char *name, const char *contents)
{
    char path[PATH_MAX];
    snprintf(path, sizeof(path), "%s/%s", cwd, name);
    return write_fixture(path, contents, strlen(contents));
}

static bool tu_remove_outputs(const struct tu_fixture *f)
{
    return unlink(f->object) == 0 && unlink(f->dep) == 0;
}

static bool tu_no_outputs(const struct tu_fixture *f)
{
    struct stat st;
    return lstat(f->object, &st) != 0 && errno == ENOENT &&
           lstat(f->dep, &st) != 0 && errno == ENOENT;
}

static bool tu_outputs_match(const struct tu_fixture *f, const char *sealed)
{
    uint8_t digest[32];
    struct stat restored, stored;
    return stat(f->object, &restored) == 0 && stat(sealed, &stored) == 0 &&
        restored.st_nlink == 1 &&
        (restored.st_ino != stored.st_ino || restored.st_dev != stored.st_dev) &&
        zcl_action_root_file_sha3(f->object, digest) &&
        memcmp(digest, f->digest[0], sizeof(digest)) == 0 &&
        zcl_action_root_file_sha3(f->dep, digest) &&
        memcmp(digest, f->digest[1], sizeof(digest)) == 0;
}

static enum zcl_dev_warm_tu_status tu_fixture_seal(const char *store,
    const uint8_t build[32], const struct tu_fixture *f)
{
    return zcl_dev_warm_tu_seal(store, build, f->observation, &f->compiled);
}

static bool tu_refuses_destination_link(const char *store, const uint8_t build[32],
    const struct zcl_dev_warm_tu *unit, const struct tu_fixture *f)
{
    if (symlink("unrelated", f->object) != 0) return false;
    struct stat st;
    return zcl_dev_warm_tu_restore(store, build, unit) == ZCL_DEV_WARM_TU_MISS &&
        lstat(f->object, &st) == 0 && S_ISLNK(st.st_mode) &&
        unlink(f->object) == 0 && tu_no_outputs(f);
}

static bool tu_refuses_store_links(const char *store, const uint8_t build[32],
    const struct zcl_dev_warm_tu *unit, const struct tu_fixture *f, const char *entry)
{
    char parked[PATH_MAX], dep[PATH_MAX];
    snprintf(parked, sizeof(parked), "%s/tu/parked", store);
    snprintf(dep, sizeof(dep), "%s/unit.d", entry);
    if (rename(entry, parked) != 0 || symlink("parked", entry) != 0 ||
        zcl_dev_warm_tu_restore(store, build, unit) != ZCL_DEV_WARM_TU_MISS ||
        !tu_no_outputs(f) || unlink(entry) != 0 || rename(parked, entry) != 0)
        return false;
    return rename(dep, parked) == 0 && symlink("../parked", dep) == 0 &&
        zcl_dev_warm_tu_restore(store, build, unit) == ZCL_DEV_WARM_TU_MISS &&
        tu_no_outputs(f) && unlink(dep) == 0 && rename(parked, dep) == 0;
}

static bool tu_refuses_pch(const char *store, const uint8_t build[32],
    const struct zcl_dev_warm_tu *unit, const struct tu_fixture *f, const char *early)
{
    char path[PATH_MAX];
    snprintf(path, sizeof(path), "%s/value.gch", early);
    return mkdir(path, 0700) == 0 &&
        zcl_dev_warm_tu_restore(store, build, unit) == ZCL_DEV_WARM_TU_REFUSED &&
        tu_no_outputs(f) && rmdir(path) == 0;
}

static int test_warm_tu(const char *root)
{
    unsigned failures = 0;
    char cwd[PATH_MAX - 128], store[PATH_MAX - 128], early[PATH_MAX], late[PATH_MAX];
    char hex[65], sealed[PATH_MAX], entry[PATH_MAX];
    struct tu_fixture a = {0}, b = {0}, clock = {0};
    const uint8_t build[32] = {1}, other_build[32] = {2};
    snprintf(cwd, sizeof(cwd), "%s/tu-work", root);
    snprintf(store, sizeof(store), "%s/tu-store", root);
    snprintf(early, sizeof(early), "%s/early", cwd);
    snprintf(late, sizeof(late), "%s/late", cwd);
    TEST("warm TUs reuse unchanged objects across revisions and fail closed") {
        ASSERT(mkdir(cwd, 0700) == 0 && mkdir(early, 0700) == 0 && mkdir(late, 0700) == 0);
        ASSERT(tu_write_fixture(cwd, "a.c", "int a(void) { return 11; }\n"));
        ASSERT(tu_write_fixture(cwd, "b.c", "#include <value>\nint b(void) { return VALUE; }\n"));
        ASSERT(tu_write_fixture(cwd, "late/value", "#define VALUE 21\n"));
        ASSERT(tu_write_fixture(cwd, "clock.c", "const char stamp[] = __TIMESTAMP__;\n"));
        ASSERT(tu_fixture_compile(cwd, "a.c", "a", &a));
        ASSERT(tu_fixture_compile(cwd, "b.c", "b", &b));
        ASSERT(tu_fixture_compile(cwd, "clock.c", "clock", &clock));
        ASSERT_EQ(tu_fixture_seal(store, build, &a), ZCL_DEV_WARM_TU_HIT);
        ASSERT_EQ(tu_fixture_seal(store, build, &b), ZCL_DEV_WARM_TU_HIT);
        ASSERT_EQ(tu_fixture_seal(store, build, &clock), ZCL_DEV_WARM_TU_REFUSED);
        ASSERT(tu_remove_outputs(&a) && tu_remove_outputs(&b) && tu_remove_outputs(&clock));

        const struct zcl_dev_warm_tu units[] = {
            {&a.replay, a.compiled.root, true}, {&b.replay, b.compiled.root, true},
            {&clock.replay, clock.compiled.root, true}, {0},
        };
        zcl_hex_encode(b.compiled.root, 32, hex);
        snprintf(entry, sizeof(entry), "%s/tu/%s", store, hex);
        snprintf(sealed, sizeof(sealed), "%s/tu/%s/unit.o", store, hex);
        ASSERT(tu_write_fixture(cwd, "a.c", "int a(void) { return 12; }\n"));
        struct zcl_dev_warm_tu_stats stats = zcl_dev_warm_tu_restore_dir(store, build, units, 4);
        ASSERT(stats.hits == 1 && stats.misses == 2 && stats.refused == 1);
        ASSERT(tu_no_outputs(&a) && tu_no_outputs(&clock) && tu_outputs_match(&b, sealed));
        ASSERT(tu_remove_outputs(&b));

        ASSERT_EQ(zcl_dev_warm_tu_restore(store, other_build, &units[1]), ZCL_DEV_WARM_TU_MISS);
        ASSERT(tu_no_outputs(&b));
        ASSERT(tu_write_fixture(cwd, "early/value", "#define VALUE 22\n"));
        ASSERT_EQ(zcl_dev_warm_tu_restore(store, build, &units[1]), ZCL_DEV_WARM_TU_MISS);
        char shadow[PATH_MAX];
        snprintf(shadow, sizeof(shadow), "%s/early/value", cwd);
        ASSERT(tu_no_outputs(&b) && unlink(shadow) == 0);

        ASSERT(tu_refuses_pch(store, build, &units[1], &b, early));
        ASSERT(tu_refuses_destination_link(store, build, &units[1], &b));
        ASSERT(tu_refuses_store_links(store, build, &units[1], &b, entry));
        struct zcl_dev_warm_tu object_only = units[1];
        object_only.install_depfile = false;
        ASSERT_EQ(zcl_dev_warm_tu_restore(store, build, &object_only), ZCL_DEV_WARM_TU_HIT);
        ASSERT(unlink(b.object) == 0 && tu_no_outputs(&b));
        ASSERT(write_fixture(sealed, "tampered", 8));
        ASSERT_EQ(zcl_dev_warm_tu_restore(store, build, &units[1]), ZCL_DEV_WARM_TU_MISS);
        ASSERT(tu_no_outputs(&b));
        PASS();
    }
_test_next:
    zcl_action_root_result_free(&a.compiled);
    zcl_action_root_result_free(&b.compiled);
    zcl_action_root_result_free(&clock.compiled);
    zcl_compile_observation_close(a.observation);
    zcl_compile_observation_close(b.observation);
    zcl_compile_observation_close(clock.observation);
    return (int)failures;
}

static bool tu_batch_sealed_matches(const char *store, const struct tu_fixture *f)
{
    char hex[65], sealed[PATH_MAX];
    zcl_hex_encode(f->compiled.root, 32, hex);
    snprintf(sealed, sizeof(sealed), "%s/tu/%s/unit.o", store, hex);
    return tu_outputs_match(f, sealed);
}

static bool tu_batch_sentinel_intact(const enum zcl_dev_warm_tu_status st[3])
{
    return st[0] == ZCL_DEV_WARM_TU_MISS &&
        st[1] == ZCL_DEV_WARM_TU_HIT &&
        st[2] == ZCL_DEV_WARM_TU_MISS;
}

static int test_warm_tu_batch_seal_refusals(const char *store, const uint8_t build[32],
    const struct zcl_dev_warm_tu_seal_item items[3])
{
    unsigned failures = 0;
    const uint8_t zero[32] = {0};
    enum zcl_dev_warm_tu_status st[3] = {
        ZCL_DEV_WARM_TU_MISS, ZCL_DEV_WARM_TU_HIT, ZCL_DEV_WARM_TU_MISS,
    };
    TEST("warm TU seal batch refuses invalid store, id, cap, NULL and aliased outputs fail-closed") {
        struct zcl_dev_warm_tu_seal_stats s =
            zcl_dev_warm_tu_seal_batch(store, zero, items, 3, st);
        ASSERT_EQ(s.sealed, 0u); ASSERT_EQ(s.skipped, 0u); ASSERT_EQ(s.refused, 3u);
        ASSERT(tu_batch_sentinel_intact(st));
        s = zcl_dev_warm_tu_seal_batch(store, NULL, items, 3, st);
        ASSERT_EQ(s.sealed, 0u); ASSERT_EQ(s.refused, 3u);
        ASSERT(tu_batch_sentinel_intact(st));
        s = zcl_dev_warm_tu_seal_batch(NULL, build, items, 3, st);
        ASSERT_EQ(s.sealed, 0u); ASSERT_EQ(s.refused, 3u);
        ASSERT(tu_batch_sentinel_intact(st));
        s = zcl_dev_warm_tu_seal_batch("", build, items, 3, st);
        ASSERT_EQ(s.sealed, 0u); ASSERT_EQ(s.refused, 3u);
        ASSERT(tu_batch_sentinel_intact(st));
        s = zcl_dev_warm_tu_seal_batch(store, build, items, ZCL_DEV_WARM_TU_BATCH_MAX + 1u, st);
        ASSERT_EQ(s.sealed, 0u); ASSERT_EQ(s.refused, 1u);
        ASSERT(tu_batch_sentinel_intact(st));
        s = zcl_dev_warm_tu_seal_batch(store, build, NULL, 3, st);
        ASSERT_EQ(s.sealed, 0u); ASSERT_EQ(s.refused, 1u);
        ASSERT(tu_batch_sentinel_intact(st));
        union {
            struct zcl_dev_warm_tu_seal_item items[3];
            enum zcl_dev_warm_tu_status statuses[3];
        } alias_items;
        memcpy(alias_items.items, items, sizeof(alias_items.items));
        s = zcl_dev_warm_tu_seal_batch(store, build, alias_items.items, 3, alias_items.statuses);
        ASSERT_EQ(s.sealed, 0u); ASSERT_EQ(s.refused, 3u);
        ASSERT(memcmp(alias_items.items, items, sizeof(alias_items.items)) == 0);
        union {
            uint8_t id[32];
            enum zcl_dev_warm_tu_status statuses[3];
        } alias_id;
        memcpy(alias_id.id, build, sizeof(alias_id.id));
        s = zcl_dev_warm_tu_seal_batch(store, alias_id.id, items, 3, alias_id.statuses);
        ASSERT_EQ(s.sealed, 0u); ASSERT_EQ(s.refused, 3u);
        ASSERT(memcmp(alias_id.id, build, sizeof(alias_id.id)) == 0);
        union {
            char path[PATH_MAX];
            enum zcl_dev_warm_tu_status statuses[3];
        } alias_store;
        snprintf(alias_store.path, sizeof(alias_store.path), "%s", store);
        s = zcl_dev_warm_tu_seal_batch(alias_store.path, build, items, 3, alias_store.statuses);
        ASSERT_EQ(s.sealed, 0u); ASSERT_EQ(s.refused, 3u);
        ASSERT(strcmp(alias_store.path, store) == 0);
        s = zcl_dev_warm_tu_seal_batch(store, build, NULL, 0, NULL);
        ASSERT_EQ(s.sealed, 0u); ASSERT_EQ(s.skipped, 0u); ASSERT_EQ(s.refused, 0u);
        PASS();
    }
_test_next:
    return (int)failures;
}

static int test_warm_tu_batch_restore_refusals(const char *store, const uint8_t build[32],
    const struct zcl_dev_warm_tu units[3], const struct tu_fixture *a,
    const struct tu_fixture *b, const struct tu_fixture *c)
{
    unsigned failures = 0;
    const uint8_t zero[32] = {0};
    enum zcl_dev_warm_tu_status st[3] = {
        ZCL_DEV_WARM_TU_MISS, ZCL_DEV_WARM_TU_HIT, ZCL_DEV_WARM_TU_MISS,
    };
    TEST("warm TU restore batch refuses invalid store, id, cap, NULL and aliased outputs fail-closed") {
        struct zcl_dev_warm_tu_stats r =
            zcl_dev_warm_tu_restore_batch(store, zero, units, 3, st);
        ASSERT_EQ(r.hits, 0u); ASSERT_EQ(r.misses, 0u); ASSERT_EQ(r.refused, 3u);
        ASSERT(tu_batch_sentinel_intact(st));
        r = zcl_dev_warm_tu_restore_batch(store, NULL, units, 3, st);
        ASSERT_EQ(r.hits, 0u); ASSERT_EQ(r.refused, 3u);
        ASSERT(tu_batch_sentinel_intact(st));
        r = zcl_dev_warm_tu_restore_batch(NULL, build, units, 3, st);
        ASSERT_EQ(r.hits, 0u); ASSERT_EQ(r.refused, 3u);
        ASSERT(tu_batch_sentinel_intact(st));
        r = zcl_dev_warm_tu_restore_batch("", build, units, 3, st);
        ASSERT_EQ(r.hits, 0u); ASSERT_EQ(r.refused, 3u);
        ASSERT(tu_batch_sentinel_intact(st));
        r = zcl_dev_warm_tu_restore_batch(store, build, units, ZCL_DEV_WARM_TU_BATCH_MAX + 1u, st);
        ASSERT_EQ(r.hits, 0u); ASSERT_EQ(r.refused, 1u);
        ASSERT(tu_batch_sentinel_intact(st));
        r = zcl_dev_warm_tu_restore_batch(store, build, NULL, 3, st);
        ASSERT_EQ(r.hits, 0u); ASSERT_EQ(r.refused, 1u);
        ASSERT(tu_batch_sentinel_intact(st));
        union {
            struct zcl_dev_warm_tu units[3];
            enum zcl_dev_warm_tu_status statuses[3];
        } alias_units;
        memcpy(alias_units.units, units, sizeof(alias_units.units));
        r = zcl_dev_warm_tu_restore_batch(store, build, alias_units.units, 3, alias_units.statuses);
        ASSERT_EQ(r.hits, 0u); ASSERT_EQ(r.refused, 3u);
        ASSERT(memcmp(alias_units.units, units, sizeof(alias_units.units)) == 0);
        union {
            uint8_t id[32];
            enum zcl_dev_warm_tu_status statuses[3];
        } alias_id;
        memcpy(alias_id.id, build, sizeof(alias_id.id));
        r = zcl_dev_warm_tu_restore_batch(store, alias_id.id, units, 3, alias_id.statuses);
        ASSERT_EQ(r.hits, 0u); ASSERT_EQ(r.refused, 3u);
        ASSERT(memcmp(alias_id.id, build, sizeof(alias_id.id)) == 0);
        union {
            char path[PATH_MAX];
            enum zcl_dev_warm_tu_status statuses[3];
        } alias_store;
        snprintf(alias_store.path, sizeof(alias_store.path), "%s", store);
        r = zcl_dev_warm_tu_restore_batch(alias_store.path, build, units, 3, alias_store.statuses);
        ASSERT_EQ(r.hits, 0u); ASSERT_EQ(r.refused, 3u);
        ASSERT(strcmp(alias_store.path, store) == 0);
        r = zcl_dev_warm_tu_restore_batch(store, build, NULL, 0, NULL);
        ASSERT_EQ(r.hits, 0u); ASSERT_EQ(r.misses, 0u); ASSERT_EQ(r.refused, 0u);
        ASSERT(tu_no_outputs(a));
        ASSERT(tu_no_outputs(b));
        ASSERT(tu_no_outputs(c));
        PASS();
    }
_test_next:
    return (int)failures;
}

static int test_warm_tu_batch_item_aliases(const char *store, const uint8_t build[32],
    const struct zcl_dev_warm_tu_seal_item items[3], const struct zcl_dev_warm_tu units[3],
    const struct tu_fixture *a, const struct tu_fixture *b, const struct tu_fixture *c)
{
    unsigned failures = 0;
    TEST("warm TU batches refuse statuses_out aliasing per-item compiled, preimage, action or prior_root") {
        union {
            struct zcl_action_root_result compiled;
            enum zcl_dev_warm_tu_status statuses[3];
        } alias_compiled;
        alias_compiled.compiled = *items[0].compiled;
        struct zcl_dev_warm_tu_seal_item seal_alias[3] = {
            {items[0].observation, &alias_compiled.compiled}, items[1], items[2],
        };
        struct zcl_dev_warm_tu_seal_stats s = zcl_dev_warm_tu_seal_batch(
            store, build, seal_alias, 3, alias_compiled.statuses);
        ASSERT_EQ(s.sealed, 0u); ASSERT_EQ(s.skipped, 0u); ASSERT_EQ(s.refused, 3u);
        ASSERT(memcmp(&alias_compiled.compiled, items[0].compiled, sizeof(alias_compiled.compiled)) == 0);

        union {
            uint8_t preimage[64];
            enum zcl_dev_warm_tu_status statuses[3];
        } alias_preimage;
        memset(alias_preimage.preimage, 0x5a, sizeof(alias_preimage.preimage));
        struct zcl_action_root_result pre_compiled = *items[0].compiled;
        pre_compiled.preimage = alias_preimage.preimage;
        pre_compiled.preimage_len = sizeof(alias_preimage.preimage);
        seal_alias[0].compiled = &pre_compiled;
        s = zcl_dev_warm_tu_seal_batch(store, build, seal_alias, 3, alias_preimage.statuses);
        ASSERT_EQ(s.sealed, 0u); ASSERT_EQ(s.refused, 3u);
        ASSERT(alias_preimage.preimage[0] == 0x5a && alias_preimage.preimage[63] == 0x5a);

        const struct zcl_action_root_request *obs_inner =
            zcl_compile_observation_request(items[0].observation);
        ASSERT(obs_inner != NULL);
        struct zcl_action_root_request saved_inner = *obs_inner;
        enum zcl_dev_warm_tu_status *obs_interior =
            (enum zcl_dev_warm_tu_status *)(void *)(uintptr_t)obs_inner;
        s = zcl_dev_warm_tu_seal_batch(store, build, items, 3, obs_interior);
        ASSERT_EQ(s.sealed, 0u); ASSERT_EQ(s.skipped, 0u); ASSERT_EQ(s.refused, 3u);
        ASSERT(memcmp(&saved_inner, obs_inner, sizeof(saved_inner)) == 0);

        union {
            struct zcl_action_root_request action;
            enum zcl_dev_warm_tu_status statuses[3];
        } alias_action;
        alias_action.action = *units[0].action;
        struct zcl_dev_warm_tu unit_alias[3] = {
            {&alias_action.action, units[0].prior_root, true}, units[1], units[2],
        };
        struct zcl_dev_warm_tu_stats r = zcl_dev_warm_tu_restore_batch(
            store, build, unit_alias, 3, alias_action.statuses);
        ASSERT_EQ(r.hits, 0u); ASSERT_EQ(r.misses, 0u); ASSERT_EQ(r.refused, 3u);
        ASSERT(memcmp(&alias_action.action, units[0].action, sizeof(alias_action.action)) == 0);

        union {
            char root_path[PATH_MAX];
            enum zcl_dev_warm_tu_status statuses[3];
        } alias_action_root;
        snprintf(alias_action_root.root_path, sizeof(alias_action_root.root_path),
                 "%s", units[0].action->root);
        struct zcl_action_root_request action_with_aliased_root = *units[0].action;
        action_with_aliased_root.root = alias_action_root.root_path;
        unit_alias[0] = (struct zcl_dev_warm_tu){
            &action_with_aliased_root, units[0].prior_root, true,
        };
        r = zcl_dev_warm_tu_restore_batch(
            store, build, unit_alias, 3, alias_action_root.statuses);
        ASSERT_EQ(r.hits, 0u); ASSERT_EQ(r.misses, 0u); ASSERT_EQ(r.refused, 3u);
        ASSERT(strcmp(alias_action_root.root_path, units[0].action->root) == 0);

        union {
            uint8_t root[32];
            enum zcl_dev_warm_tu_status statuses[3];
        } alias_root;
        memcpy(alias_root.root, units[0].prior_root, sizeof(alias_root.root));
        unit_alias[0] = (struct zcl_dev_warm_tu){units[0].action, alias_root.root, true};
        r = zcl_dev_warm_tu_restore_batch(store, build, unit_alias, 3, alias_root.statuses);
        ASSERT_EQ(r.hits, 0u); ASSERT_EQ(r.misses, 0u); ASSERT_EQ(r.refused, 3u);
        ASSERT(memcmp(alias_root.root, units[0].prior_root, sizeof(alias_root.root)) == 0);

        ASSERT(tu_no_outputs(a));
        ASSERT(tu_no_outputs(b));
        ASSERT(tu_no_outputs(c));
        PASS();
    }
_test_next:
    return (int)failures;
}

static int test_warm_tu_batch_zero_count_refusals(const char *store, const uint8_t build[32])
{
    unsigned failures = 0;
    const uint8_t zero[32] = {0};
    enum zcl_dev_warm_tu_status st[3] = {
        ZCL_DEV_WARM_TU_MISS, ZCL_DEV_WARM_TU_HIT, ZCL_DEV_WARM_TU_MISS,
    };
    TEST("warm TU batches refuse count == 0 with invalid store or build_system_id returning refused == 1") {
        struct zcl_dev_warm_tu_seal_stats s = zcl_dev_warm_tu_seal_batch(NULL, build, NULL, 0, st);
        ASSERT_EQ(s.sealed, 0u); ASSERT_EQ(s.skipped, 0u); ASSERT_EQ(s.refused, 1u);
        ASSERT(tu_batch_sentinel_intact(st));
        s = zcl_dev_warm_tu_seal_batch("", build, NULL, 0, st);
        ASSERT_EQ(s.sealed, 0u); ASSERT_EQ(s.refused, 1u);
        ASSERT(tu_batch_sentinel_intact(st));
        s = zcl_dev_warm_tu_seal_batch(store, NULL, NULL, 0, st);
        ASSERT_EQ(s.sealed, 0u); ASSERT_EQ(s.refused, 1u);
        ASSERT(tu_batch_sentinel_intact(st));
        s = zcl_dev_warm_tu_seal_batch(store, zero, NULL, 0, st);
        ASSERT_EQ(s.sealed, 0u); ASSERT_EQ(s.refused, 1u);
        ASSERT(tu_batch_sentinel_intact(st));

        struct zcl_dev_warm_tu_stats r = zcl_dev_warm_tu_restore_batch(NULL, build, NULL, 0, st);
        ASSERT_EQ(r.hits, 0u); ASSERT_EQ(r.misses, 0u); ASSERT_EQ(r.refused, 1u);
        ASSERT(tu_batch_sentinel_intact(st));
        r = zcl_dev_warm_tu_restore_batch("", build, NULL, 0, st);
        ASSERT_EQ(r.hits, 0u); ASSERT_EQ(r.refused, 1u);
        ASSERT(tu_batch_sentinel_intact(st));
        r = zcl_dev_warm_tu_restore_batch(store, NULL, NULL, 0, st);
        ASSERT_EQ(r.hits, 0u); ASSERT_EQ(r.refused, 1u);
        ASSERT(tu_batch_sentinel_intact(st));
        r = zcl_dev_warm_tu_restore_batch(store, zero, NULL, 0, st);
        ASSERT_EQ(r.hits, 0u); ASSERT_EQ(r.refused, 1u);
        ASSERT(tu_batch_sentinel_intact(st));
        PASS();
    }
_test_next:
    return (int)failures;
}

static bool tu_batch_setup(const char *cwd, struct tu_fixture *a, struct tu_fixture *b,
    struct tu_fixture *c, struct tu_fixture *clock)
{
    char early[PATH_MAX], late[PATH_MAX];
    snprintf(early, sizeof(early), "%s/early", cwd);
    snprintf(late, sizeof(late), "%s/late", cwd);
    return mkdir(cwd, 0700) == 0 && mkdir(early, 0700) == 0 && mkdir(late, 0700) == 0 &&
        tu_write_fixture(cwd, "a.c", "int batch_a(void) { return 101; }\n") &&
        tu_write_fixture(cwd, "b.c", "int batch_b(void) { return 202; }\n") &&
        tu_write_fixture(cwd, "c.c", "int batch_c(void) { return 303; }\n") &&
        tu_write_fixture(cwd, "clock.c", "const char stamp[] = __TIMESTAMP__;\n") &&
        tu_fixture_compile(cwd, "a.c", "a", a) &&
        tu_fixture_compile(cwd, "b.c", "b", b) &&
        tu_fixture_compile(cwd, "c.c", "c", c) &&
        tu_fixture_compile(cwd, "clock.c", "clock", clock);
}

static int test_warm_tu_batch(const char *root)
{
    unsigned failures = 0;
    char cwd[PATH_MAX - 128], store[PATH_MAX - 128];
    struct tu_fixture a = {0}, b = {0}, c = {0}, clock = {0};
    const uint8_t build[32] = {0x33};
    snprintf(cwd, sizeof(cwd), "%s/tu-batch-work", root);
    snprintf(store, sizeof(store), "%s/tu-batch-store", root);
    TEST("warm TU seal batch and restore batch roundtrip 3 TUs and report per-TU status") {
        ASSERT(tu_batch_setup(cwd, &a, &b, &c, &clock));
        const struct zcl_dev_warm_tu_seal_item items[3] = {
            {a.observation, &a.compiled},
            {b.observation, &b.compiled},
            {c.observation, &c.compiled},
        };
        enum zcl_dev_warm_tu_status st[3] = {
            ZCL_DEV_WARM_TU_REFUSED, ZCL_DEV_WARM_TU_REFUSED, ZCL_DEV_WARM_TU_REFUSED,
        };
        struct zcl_dev_warm_tu_seal_stats sealed =
            zcl_dev_warm_tu_seal_batch(store, build, items, 3, st);
        ASSERT_EQ(sealed.sealed, 3u);
        ASSERT_EQ(sealed.skipped, 0u);
        ASSERT_EQ(sealed.refused, 0u);
        ASSERT_EQ(st[0], ZCL_DEV_WARM_TU_HIT);
        ASSERT_EQ(st[1], ZCL_DEV_WARM_TU_HIT);
        ASSERT_EQ(st[2], ZCL_DEV_WARM_TU_HIT);

        const struct zcl_dev_warm_tu_seal_item mixed[2] = {
            {a.observation, &a.compiled},
            {clock.observation, &clock.compiled},
        };
        enum zcl_dev_warm_tu_status mixed_st[2] = {ZCL_DEV_WARM_TU_MISS, ZCL_DEV_WARM_TU_MISS};
        sealed = zcl_dev_warm_tu_seal_batch(store, build, mixed, 2, mixed_st);
        ASSERT_EQ(sealed.sealed, 1u);
        ASSERT_EQ(sealed.skipped, 0u);
        ASSERT_EQ(sealed.refused, 1u);
        ASSERT_EQ(mixed_st[0], ZCL_DEV_WARM_TU_HIT);
        ASSERT_EQ(mixed_st[1], ZCL_DEV_WARM_TU_REFUSED);

        ASSERT(tu_remove_outputs(&a));
        ASSERT(tu_remove_outputs(&b));
        ASSERT(tu_remove_outputs(&c));
        ASSERT(tu_remove_outputs(&clock));

        const struct zcl_dev_warm_tu units[3] = {
            {&a.replay, a.compiled.root, true},
            {&b.replay, b.compiled.root, true},
            {&c.replay, c.compiled.root, true},
        };
        struct zcl_dev_warm_tu_stats restored =
            zcl_dev_warm_tu_restore_batch(store, build, units, 3, st);
        ASSERT_EQ(restored.hits, 3u);
        ASSERT_EQ(restored.misses, 0u);
        ASSERT_EQ(restored.refused, 0u);
        ASSERT_EQ(st[0], ZCL_DEV_WARM_TU_HIT);
        ASSERT_EQ(st[1], ZCL_DEV_WARM_TU_HIT);
        ASSERT_EQ(st[2], ZCL_DEV_WARM_TU_HIT);
        ASSERT(tu_batch_sealed_matches(store, &a));
        ASSERT(tu_batch_sealed_matches(store, &b));
        ASSERT(tu_batch_sealed_matches(store, &c));

        ASSERT(tu_remove_outputs(&a));
        ASSERT(tu_remove_outputs(&b));
        ASSERT(tu_remove_outputs(&c));
        ASSERT(tu_write_fixture(cwd, "b.c", "int batch_b(void) { return 999; }\n"));
        restored = zcl_dev_warm_tu_restore_batch(store, build, units, 3, st);
        ASSERT_EQ(restored.hits, 2u);
        ASSERT_EQ(restored.misses, 1u);
        ASSERT_EQ(restored.refused, 0u);
        ASSERT_EQ(st[0], ZCL_DEV_WARM_TU_HIT);
        ASSERT_EQ(st[1], ZCL_DEV_WARM_TU_MISS);
        ASSERT_EQ(st[2], ZCL_DEV_WARM_TU_HIT);
        ASSERT(tu_batch_sealed_matches(store, &a));
        ASSERT(tu_no_outputs(&b));
        ASSERT(tu_batch_sealed_matches(store, &c));

        ASSERT(tu_remove_outputs(&a));
        ASSERT(tu_remove_outputs(&c));
        restored = zcl_dev_warm_tu_restore_batch(store, build, units, 3, NULL);
        ASSERT_EQ(restored.hits, 2u);
        ASSERT_EQ(restored.misses, 1u);
        ASSERT_EQ(restored.refused, 0u);
        ASSERT(tu_remove_outputs(&a));
        ASSERT(tu_remove_outputs(&c));
        PASS();
        failures += (unsigned)test_warm_tu_batch_seal_refusals(store, build, items);
        failures += (unsigned)test_warm_tu_batch_restore_refusals(store, build, units, &a, &b, &c);
        failures += (unsigned)test_warm_tu_batch_item_aliases(store, build, items, units, &a, &b, &c);
        failures += (unsigned)test_warm_tu_batch_zero_count_refusals(store, build);
    }
_test_next:
    zcl_action_root_result_free(&a.compiled);
    zcl_action_root_result_free(&b.compiled);
    zcl_action_root_result_free(&c.compiled);
    zcl_action_root_result_free(&clock.compiled);
    zcl_compile_observation_close(a.observation);
    zcl_compile_observation_close(b.observation);
    zcl_compile_observation_close(c.observation);
    zcl_compile_observation_close(clock.observation);
    return (int)failures;
}

static const char tu_c23_source[] =
    "#include <stdint.h>\n"
    "#pragma once\n"
    "#define TU_CAT_(a, b) a##b\n"
    "#define TU_CAT(a, b) TU_CAT_(a, b)\n"
    "#define TU_SUM(a, b) ((a) + \\\n"
    "                        (b))\n"
    "/* __DATE__ #embed #line */\n"
    "// __TIME__ #include \"../escape.h\"\n"
    "__asm__(\"nop\");\n"
    "int legacy_import_foo(void);\n"
    "int TU_CAT(legacy_import_, foo)(void) {\n"
    "    static const char text[] = \"\\n ../ #1 #/ // pragma import embed\";\n"
    "    static const char quoted[] = \"\\\"__DATE__\\\"\";\n"
    "    char slash = '\\\\';\n"
    "    char quote = '\\'';\n"
    "    return (int)TU_SUM(sizeof(uint32_t), text[0]) + quoted[0] + slash + quote;\n"
    "}\n";

static int test_warm_tu_c23_roundtrip(const char *root)
{
    unsigned failures = 0;
    char cwd[PATH_MAX], store[PATH_MAX], hex[65], sealed[PATH_MAX];
    const uint8_t build[32] = {12};
    struct tu_fixture f = {0};
    struct zcl_dev_warm_tu unit;
    snprintf(cwd, sizeof(cwd), "%s/c23-work", root);
    snprintf(store, sizeof(store), "%s/c23-store", root);
    TEST("real C23 and pinned system headers admit and hit the warm TU cache") {
        ASSERT(mkdir(cwd, 0700) == 0);
        ASSERT(tu_write_fixture(cwd, "c23.c", tu_c23_source));
        ASSERT(tu_fixture_compile(cwd, "c23.c", "c23", &f));
        ASSERT_EQ(tu_fixture_seal(store, build, &f), ZCL_DEV_WARM_TU_HIT);
        ASSERT(tu_remove_outputs(&f));
        unit = (struct zcl_dev_warm_tu){&f.replay, f.compiled.root, true};
        ASSERT_EQ(zcl_dev_warm_tu_restore(store, build, &unit), ZCL_DEV_WARM_TU_HIT);
        zcl_hex_encode(f.compiled.root, 32, hex);
        snprintf(sealed, sizeof(sealed), "%s/tu/%s/unit.o", store, hex);
        ASSERT(tu_outputs_match(&f, sealed));
        ASSERT(tu_remove_outputs(&f));
        PASS();
    }
_test_next:
    zcl_action_root_result_free(&f.compiled);
    zcl_compile_observation_close(f.observation);
    return (int)failures;
}

static bool indexed_snapshot(const char *path, const char *b_source)
{
    char early[PATH_MAX], late[PATH_MAX];
    snprintf(early, sizeof(early), "%s/early", path);
    snprintf(late, sizeof(late), "%s/late", path);
    return mkdir(path, 0700) == 0 && mkdir(early, 0700) == 0 &&
        mkdir(late, 0700) == 0 &&
        tu_write_fixture(path, "a.c", "#include <shared.h>\nint a(void) { return VALUE; }\n") &&
        tu_write_fixture(path, "b.c", b_source) &&
        tu_write_fixture(path, "late/shared.h", "#define VALUE 31\n");
}

static bool indexed_restore_matches(const char *store, const struct tu_fixture *f)
{
    char hex[65], sealed[PATH_MAX];
    zcl_hex_encode(f->compiled.root, 32, hex);
    snprintf(sealed, sizeof(sealed), "%s/tu/%s/unit.o", store, hex);
    return tu_outputs_match(f, sealed);
}

static void indexed_hint_path(const char *store, const uint8_t build[32],
    const char *output, char path[PATH_MAX])
{
    uint8_t digest[32];
    char key[65], build_hex[65];
    struct sha3_256_ctx hash;
    sha3_256_init(&hash);
    sha3_256_write(&hash, build, 32);
    sha3_256_write(&hash, (const uint8_t *)output, strlen(output));
    sha3_256_finalize(&hash, digest);
    zcl_hex_encode(digest, sizeof(digest), key);
    zcl_hex_encode(build, 32, build_hex);
    snprintf(path, PATH_MAX, "%s/tu-hints/%s/%s.hint", store, build_hex, key);
}

static bool indexed_miss(const char *store, const uint8_t build[32],
    const struct tu_fixture *f)
{
    return zcl_dev_warm_tu_restore_indexed(store, build, &f->replay, true) ==
        ZCL_DEV_WARM_TU_MISS && tu_no_outputs(f);
}

static int test_indexed_hint_tamper(const char *root, const char *store,
    const uint8_t build[32], const struct tu_fixture *a, const struct tu_fixture *b)
{
    unsigned failures = 0;
    char hint[PATH_MAX], outside[PATH_MAX], hints[PATH_MAX], parked[PATH_MAX];
    const uint8_t garbage[33] = {0xff};
    uint8_t got[32];
    indexed_hint_path(store, build, "a.o", hint);
    snprintf(outside, sizeof(outside), "%s/outside.hint", root);
    snprintf(hints, sizeof(hints), "%s/tu-hints", store);
    snprintf(parked, sizeof(parked), "%s/parked-hints", root);
    TEST("TU hints fail closed on malformed records, wrong roots, links and unsafe modes") {
        ASSERT(zcl_dev_warm_tu_hint_write(store, build, "a.o", b->compiled.root));
        ASSERT(indexed_miss(store, build, a));
        ASSERT(write_fixture(hint, garbage, 32) && indexed_miss(store, build, a));
        ASSERT(write_fixture(hint, garbage, 31) && indexed_miss(store, build, a));
        ASSERT(write_fixture(hint, garbage, 33) && indexed_miss(store, build, a));
        ASSERT(unlink(hint) == 0 && mkfifo(hint, 0600) == 0 && indexed_miss(store, build, a));
        ASSERT(unlink(hint) == 0 && write_fixture(outside, a->compiled.root, 32));
        ASSERT(chmod(outside, 0600) == 0 && symlink(outside, hint) == 0);
        ASSERT(indexed_miss(store, build, a));
        ASSERT(zcl_dev_warm_tu_hint_write(store, build, "a.o", a->compiled.root));
        uint8_t actual[32], expected[32];
        sha3_256(a->compiled.root, 32, expected);
        ASSERT(zcl_action_root_file_sha3(outside, actual) && !memcmp(actual, expected, 32));
        ASSERT(chmod(hint, 0644) == 0 && indexed_miss(store, build, a));
        ASSERT(chmod(hint, 0600) == 0);
        ASSERT(rename(hints, parked) == 0 && symlink(parked, hints) == 0);
        ASSERT(indexed_miss(store, build, a));
        ASSERT(!zcl_dev_warm_tu_hint_write(store, build, "a.o", b->compiled.root));
        ASSERT(unlink(hints) == 0 && rename(parked, hints) == 0);
        ASSERT(zcl_dev_warm_tu_hint_read(store, build, "a.o", got) &&
               !memcmp(got, a->compiled.root, sizeof(got)));
        static const char *const invalid[] = {"", "/a.o", "../a.o", "out/../a.o",
                                              "./a.o", "out//a.o", "a.o/"};
        for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); ++i) {
            ASSERT(!zcl_dev_warm_tu_hint_read(store, build, invalid[i], got));
            ASSERT(!zcl_dev_warm_tu_hint_write(store, build, invalid[i], a->compiled.root));
        }
        PASS();
    }
_test_next:
    return (int)failures;
}

static int test_indexed_warm_tu(const char *root)
{
    unsigned failures = 0;
    char rev_a[PATH_MAX], rev_b[PATH_MAX], rev_c[PATH_MAX], live[PATH_MAX], store[PATH_MAX];
    snprintf(rev_a, sizeof(rev_a), "%s/rev_a", root);
    snprintf(rev_b, sizeof(rev_b), "%s/rev_b", root);
    snprintf(rev_c, sizeof(rev_c), "%s/rev_c", root);
    snprintf(live, sizeof(live), "%s/index-work", root);
    snprintf(store, sizeof(store), "%s/index-store", root);
    const char old_b[] = "#include <shared.h>\nint b(void) { return VALUE; }\n";
    const char new_b[] = "#include <shared.h>\nint b(void) { return VALUE + 1; }\n";
    const uint8_t build[32] = {7}, other_build[32] = {8};
    struct tu_fixture a = {0}, b = {0}, updated = {0};
    TEST("indexed warm TUs restore across snapshots and compile only the changed TU") {
        ASSERT(indexed_snapshot(rev_a, old_b) && indexed_snapshot(rev_b, new_b) &&
               indexed_snapshot(rev_c, new_b));
        /* The signed TU manifest binds the compile cwd. Mount each snapshot
         * at the same spelling by moving its directory into the live slot. */
        ASSERT(rename(rev_a, live) == 0);
        ASSERT(tu_fixture_compile(live, "a.c", "a", &a));
        ASSERT(tu_fixture_compile(live, "b.c", "b", &b));
        ASSERT_EQ(zcl_dev_warm_tu_seal_indexed(store, build, a.observation, &a.compiled),
                  ZCL_DEV_WARM_TU_HIT);
        ASSERT_EQ(zcl_dev_warm_tu_seal_indexed(store, build, b.observation, &b.compiled),
                  ZCL_DEV_WARM_TU_HIT);
        ASSERT(rename(live, rev_a) == 0 && rename(rev_b, live) == 0);
        struct zcl_action_root_request actions[] = {a.replay, b.replay};
        struct zcl_dev_warm_tu_stats stats =
            zcl_dev_warm_tu_restore_indexed_dir(store, build, actions, 2, true);
        ASSERT_EQ(stats.hits, 1u);
        ASSERT_EQ(stats.misses, 1u);
        ASSERT_EQ(stats.refused, 0u);
        ASSERT(indexed_restore_matches(store, &a) && tu_no_outputs(&b));

        ASSERT(tu_fixture_compile(live, "b.c", "b", &updated));
        ASSERT_EQ(zcl_dev_warm_tu_seal_indexed(store, build, updated.observation, &updated.compiled),
                  ZCL_DEV_WARM_TU_HIT);
        ASSERT(rename(live, rev_b) == 0 && rename(rev_c, live) == 0);
        stats = zcl_dev_warm_tu_restore_indexed_dir(store, build, actions, 2, true);
        ASSERT_EQ(stats.hits, 2u);
        ASSERT_EQ(stats.misses, 0u);
        ASSERT_EQ(stats.refused, 0u);
        ASSERT(indexed_restore_matches(store, &a) && indexed_restore_matches(store, &updated));
        ASSERT(tu_remove_outputs(&a) && tu_remove_outputs(&updated));

        stats = zcl_dev_warm_tu_restore_indexed_dir(store, other_build, actions, 2, true);
        ASSERT_EQ(stats.hits, 0u);
        ASSERT_EQ(stats.misses, 2u);
        ASSERT_EQ(stats.refused, 0u);
        ASSERT(tu_no_outputs(&a) && tu_no_outputs(&updated));
        ASSERT(tu_write_fixture(live, "late/shared.h", "#define VALUE 47\n"));
        stats = zcl_dev_warm_tu_restore_indexed_dir(store, build, actions, 2, true);
        ASSERT_EQ(stats.hits, 0u);
        ASSERT_EQ(stats.misses, 2u);
        ASSERT_EQ(stats.refused, 0u);
        ASSERT(tu_no_outputs(&a) && tu_no_outputs(&updated));
        ASSERT(tu_write_fixture(live, "late/shared.h", "#define VALUE 31\n"));
        PASS();
        failures += (unsigned)test_indexed_hint_tamper(root, store, build, &a, &updated);
    }
_test_next:
    zcl_action_root_result_free(&a.compiled);
    zcl_action_root_result_free(&b.compiled);
    zcl_action_root_result_free(&updated.compiled);
    zcl_compile_observation_close(a.observation);
    zcl_compile_observation_close(b.observation);
    zcl_compile_observation_close(updated.observation);
    return (int)failures;
}

static bool epoch_test_directory(const char *work, const char *epoch)
{
    char path[PATH_MAX];
    snprintf(path, sizeof(path), "%s/build", work);
    if (mkdir(path, 0700) != 0) return false;
    snprintf(path, sizeof(path), "%s/build/dev-obj", work);
    if (mkdir(path, 0700) != 0) return false;
    snprintf(path, sizeof(path), "%s/build/dev-obj/epochs", work);
    if (mkdir(path, 0700) != 0) return false;
    snprintf(path, sizeof(path), "%s/%s", work, epoch);
    return mkdir(path, 0700) == 0;
}

static int test_warm_tu_epoch(const char *root)
{
    unsigned failures = 0;
    char work[PATH_MAX], store[PATH_MAX], output[PATH_MAX];
    snprintf(work, sizeof(work), "%s/epoch-work", root);
    snprintf(store, sizeof(store), "%s/epoch-store", root);
    snprintf(output, sizeof(output), "%s/epoch-work/build/dev-obj/epochs/profile", root);
    const struct zcl_dev_warm_tu_epoch_unit ua = {
        "build/dev-obj/epochs/profile", "a.o", "a.d", "a.c",
    }, ub = {
        "build/dev-obj/epochs/profile", "b.o", "b.d", "b.c",
    };
    const uint8_t build[32] = {9}, other[32] = {10};
    struct tu_fixture a = {0}, b = {0};
    TEST("epoch TU harvest and seed restore unchanged object and depfile across A-B-A") {
        ASSERT(indexed_snapshot(work, "int b(void) { return 2; }\n"));
        ASSERT(epoch_test_directory(work, ua.epoch) && mkdir(store, 0700) == 0);
        ASSERT(tu_fixture_compile(work, "a.c", "build/dev-obj/epochs/profile/a", &a));
        ASSERT(tu_fixture_compile(work, "b.c", "build/dev-obj/epochs/profile/b", &b));
        ASSERT_EQ(zcl_dev_warm_tu_harvest_epoch(store, build, &ua, a.observation, &a.compiled),
                  ZCL_DEV_WARM_TU_HIT);
        ASSERT_EQ(zcl_dev_warm_tu_harvest_epoch(store, build, &ub, b.observation, &b.compiled),
                  ZCL_DEV_WARM_TU_HIT);
        const char tampered[] = "build/dev-obj/epochs/profile/a.o: a.c ../escape.h\n";
        ASSERT(write_fixture(a.dep, tampered, sizeof(tampered) - 1));
        ASSERT_EQ(zcl_dev_warm_tu_harvest_epoch(store, build, &ua, a.observation, &a.compiled),
                  ZCL_DEV_WARM_TU_REFUSED);
        ASSERT(tu_remove_outputs(&a) && tu_remove_outputs(&b));
        ASSERT(rmdir(output) == 0 && mkdir(output, 0700) == 0);

        ASSERT(tu_write_fixture(work, "late/shared.h", "#define VALUE 47\n"));
        ASSERT_EQ(zcl_dev_warm_tu_seed_epoch(store, build, &ua, &a.replay), ZCL_DEV_WARM_TU_MISS);
        ASSERT(tu_no_outputs(&a));
        ASSERT_EQ(zcl_dev_warm_tu_seed_epoch(store, other, &ub, &b.replay), ZCL_DEV_WARM_TU_MISS);
        const char *argv[32];
        ASSERT(b.replay.argc < sizeof(argv) / sizeof(argv[0]));
        memcpy(argv, b.replay.argv, b.replay.argc * sizeof(argv[0]));
        argv[b.replay.argc] = "-O2";
        struct zcl_action_root_request changed = b.replay;
        changed.argv = argv;
        ++changed.argc;
        ASSERT_EQ(zcl_dev_warm_tu_seed_epoch(store, build, &ub, &changed), ZCL_DEV_WARM_TU_MISS);
        changed = b.replay;
        changed.toolchain_root[0] ^= 1u;
        ASSERT_EQ(zcl_dev_warm_tu_seed_epoch(store, build, &ub, &changed), ZCL_DEV_WARM_TU_MISS);
        ASSERT(tu_no_outputs(&b));
        ASSERT_EQ(zcl_dev_warm_tu_seed_epoch(store, build, &ub, &b.replay), ZCL_DEV_WARM_TU_HIT);
        ASSERT(indexed_restore_matches(store, &b));

        ASSERT(tu_write_fixture(work, "late/shared.h", "#define VALUE 31\n"));
        ASSERT_EQ(zcl_dev_warm_tu_seed_epoch(store, build, &ua, &a.replay), ZCL_DEV_WARM_TU_HIT);
        ASSERT(indexed_restore_matches(store, &a));
        PASS();
    }
_test_next:
    zcl_action_root_result_free(&a.compiled);
    zcl_action_root_result_free(&b.compiled);
    zcl_compile_observation_close(a.observation);
    zcl_compile_observation_close(b.observation);
    return (int)failures;
}

static size_t tu_fixture_read(const char *path, char *bytes, size_t cap)
{
    FILE *file = fopen(path, "rb");
    if (!file) return 0;
    size_t n = fread(bytes, 1, cap, file);
    bool complete = feof(file) && !ferror(file);
    return fclose(file) == 0 && complete ? n : 0;
}

static bool tu_fixture_bytes_equal(const char *a, const char *b)
{
    char left[16384], right[16384];
    size_t n = tu_fixture_read(a, left, sizeof(left));
    return n && n == tu_fixture_read(b, right, sizeof(right)) && memcmp(left, right, n) == 0;
}

static bool tu_relocation_compile(const char *cwd, bool map, bool no_switches,
    struct tu_fixture *f)
{
    char prefix[PATH_MAX + 32];
    snprintf(prefix, sizeof(prefix), "-ffile-prefix-map=%s=/zclassic23", cwd);
    const char *flags[3] = {"-g"};
    size_t n = 1;
    if (map) flags[n++] = prefix;
    if (no_switches) flags[n++] = "-gno-record-gcc-switches";
    return tu_fixture_compile_flags(cwd, "a.c", "build/dev-obj/epochs/profile/a", flags, n, f);
}

static bool tu_relocation_restore(const char *store, const uint8_t build[32],
    const struct zcl_dev_warm_tu_epoch_unit *unit, struct tu_fixture *b,
    enum zcl_dev_warm_tu_status expected)
{
    char cold_object[PATH_MAX], cold_dep[PATH_MAX], bytes[1024] = {0};
    snprintf(cold_object, sizeof(cold_object), "%s/cold.o", b->replay.root);
    snprintf(cold_dep, sizeof(cold_dep), "%s/cold.d", b->replay.root);
    /* The observer exposes verified replay facts after the cold compile. */
    if (rename(b->object, cold_object) != 0 || rename(b->dep, cold_dep) != 0 ||
        zcl_dev_warm_tu_seed_epoch(store, build, unit, &b->replay) != expected)
        return false;
    if (expected == ZCL_DEV_WARM_TU_MISS) return tu_no_outputs(b);
    /* Hosted GCC on glibc also records its implicit system header. Keep
     * the target and both workspace paths exact across generations. */
    const char *driver = strrchr(b->replay.argv[0], '/');
    const char *rule = "build/dev-obj/epochs/profile/a.o: a.c late/shared.h\n";
    if (driver && strstr(driver, "gcc") && access("/usr/include/stdc-predef.h", R_OK) == 0)
        rule = "build/dev-obj/epochs/profile/a.o: a.c /usr/include/stdc-predef.h \\\n"
               " late/shared.h\n";
    return tu_fixture_bytes_equal(cold_object, b->object) &&
        tu_fixture_bytes_equal(cold_dep, b->dep) && tu_fixture_read(b->dep, bytes, sizeof(bytes) - 1) &&
        strcmp(bytes, rule) == 0;
}

static bool tu_lexer_chunk(struct zcl_dev_warm_tu_lexer *state,
    const char *bytes, size_t count, unsigned policy)
{
    bool system = (policy & ZCL_DEV_WARM_TU_LEX_SYSTEM) != 0;
    if (policy & ZCL_DEV_WARM_TU_LEX_RELOCATE)
        return zcl_dev_warm_tu_source_relocatable(bytes, count, state, system);
    return zcl_dev_warm_tu_lexer_scan(state, bytes, count, policy);
}

static bool tu_lexer_admits(const char *text, unsigned policy, bool bytewise)
{
    struct zcl_dev_warm_tu_lexer state = {0};
    size_t count = strlen(text);
    if (!bytewise)
        return tu_lexer_chunk(&state, text, count, policy) &&
            zcl_dev_warm_tu_lexer_finish(&state);
    for (size_t i = 0; i < count; ++i)
        if (!tu_lexer_chunk(&state, text + i, 1, policy)) return false;
    return zcl_dev_warm_tu_lexer_finish(&state);
}

static bool tu_lexer_admits_all(const char *text, unsigned policy)
{
    return tu_lexer_admits(text, policy, false) && tu_lexer_admits(text, policy, true);
}

static bool tu_lexer_refuses(const char *text)
{
    return !tu_lexer_admits_all(text, 0) &&
        !tu_lexer_admits_all(text, ZCL_DEV_WARM_TU_LEX_RELOCATE);
}

static int test_warm_tu_relocation_policy(const char *root)
{
    unsigned failures = 0;
    char map[PATH_MAX + 32], other[PATH_MAX + 32], include[PATH_MAX + 8];
    snprintf(map, sizeof(map), "-ffile-prefix-map=%s=/zclassic23", root);
    snprintf(other, sizeof(other), "-fdebug-prefix-map=%s=/other", root);
    snprintf(include, sizeof(include), "-I%s/include", root);
    const char *argv[] = {"/usr/bin/cc", "-g", "-gno-record-gcc-switches", map, NULL};
    struct zcl_action_root_request action = {.root = root, .argv = argv, .argc = 4};
    TEST("relocatable TU policy refuses duplicate maps, conflicting maps, physical argv and line markers") {
        ASSERT(strcmp(zcl_dev_warm_tu_cwd_identity(&action),
                      "-ffile-prefix-map=<WORKTREE>=/zclassic23") == 0);
        ++action.argc;
        const char *refused[] = {map, other, include, "-grecord-gcc-switches"};
        for (size_t i = 0; i < sizeof(refused) / sizeof(refused[0]); ++i) {
            argv[4] = refused[i];
            ASSERT(zcl_dev_warm_tu_cwd_identity(&action) == root);
        }
        struct zcl_dev_warm_tu_lexer directive = {0};
        ASSERT(zcl_dev_warm_tu_source_relocatable("#  li", 5, &directive, false));
        ASSERT(!zcl_dev_warm_tu_source_relocatable("ne", 2, &directive, false));
        PASS();
    }
    TEST("C23 lexer admits real source in whole and bytewise chunks but fails closed") {
        static const char *const safe[] = {
            "#include <stdint.h>\n",
            "#include \"foo..bar.h\"\n",
            "#define HEADER <stdint.h>\n#include HEADER\n",
            "#pragma once\n#define TU_CAT(a, b) a##b\n",
            "#define TU_SUM(a, b) ((a) + \\\n(b))\n",
            "const char s[] = \"\\n ../ #1 #/ // pragma import embed\";\n",
            "/* __DATE__ #embed #line */\n// __TIME__\n",
            "int legacy_import_foo;\n__asm__(\"nop\");\n",
            "const char q = '\\''; const char b = '\\\\';\n",
        };
        for (size_t i = 0; i < sizeof(safe) / sizeof(safe[0]); ++i) {
            ASSERT(tu_lexer_admits_all(safe[i], 0));
            ASSERT(tu_lexer_admits_all(safe[i], ZCL_DEV_WARM_TU_LEX_RELOCATE));
        }
        ASSERT(tu_lexer_admits_all("__FILE__ __BASE_FILE__\n", 0));
        ASSERT(tu_lexer_admits_all("__FILE__ __BASE_FILE__\n",
                                   ZCL_DEV_WARM_TU_LEX_RELOCATE));
        ASSERT(tu_lexer_admits_all("#include_next <stdint.h>\n",
                                   ZCL_DEV_WARM_TU_LEX_SYSTEM));
        ASSERT(tu_lexer_admits_all("#include_next \"../pinned.h\"\n",
                                   ZCL_DEV_WARM_TU_LEX_SYSTEM |
                                   ZCL_DEV_WARM_TU_LEX_RELOCATE));
        ASSERT(tu_lexer_admits_all("#include \"/pinned.h\"\n",
                                   ZCL_DEV_WARM_TU_LEX_SYSTEM));
        static const char *const unsafe[] = {
            "__DATE__", "__TIME__", "__TIMESTAMP__",
            "const char *s = __DA\\\nTE__;\n",
            "#line 1 \"forged.c\"\n", "%:line 1 \"forged.c\"\n",
            "# /* forge */ line 1 \"forged.c\"\n",
            "#embed \"payload.bin\"\n",
            "#if __has_embed(\"payload.bin\")\n#endif\n",
            "#include \"../escape.h\"\n", "#include \"dir/../escape.h\"\n",
            "#include \"..\\escape.h\"\n", "#include \"/escape.h\"\n",
            "#include <../escape.h>\n", "#include \"C:/escape.h\"\n",
            "#include_next <stdint.h>\n", "/*", "const char s[] = \"x;",
        };
        for (size_t i = 0; i < sizeof(unsafe) / sizeof(unsafe[0]); ++i)
            ASSERT(tu_lexer_refuses(unsafe[i]));
        PASS();
    }
_test_next:
    return (int)failures;
}

static int test_warm_tu_relocation(const char *root, const char *name, bool map, bool no_switches)
{
    unsigned failures = 0;
    char a_root[PATH_MAX], b_root[PATH_MAX], store[PATH_MAX];
    snprintf(a_root, sizeof(a_root), "%s/%s-gen-A", root, name);
    snprintf(b_root, sizeof(b_root), "%s/%s-gen-B-longer", root, name);
    snprintf(store, sizeof(store), "%s/%s-store", root, name);
    const struct zcl_dev_warm_tu_epoch_unit unit = {
        "build/dev-obj/epochs/profile", "a.o", "a.d", "a.c",
    };
    const uint8_t build[32] = {11};
    struct tu_fixture a = {0}, b = {0};
    const char *verdict = !map ? "gen-A to gen-B -g TU misses without the file prefix map" :
        !no_switches ? "gen-A to gen-B -g TU misses without switch recording suppression" :
        "gen-A to gen-B -g TU hits, object matches cold compile byte-for-byte, depfile stays relative";
    TEST(verdict) {
        ASSERT(indexed_snapshot(a_root, "") && indexed_snapshot(b_root, ""));
        ASSERT(epoch_test_directory(a_root, unit.epoch) && epoch_test_directory(b_root, unit.epoch));
        ASSERT(mkdir(store, 0700) == 0);
        ASSERT(tu_relocation_compile(a_root, map, no_switches, &a));
        ASSERT_EQ(zcl_dev_warm_tu_harvest_epoch(store, build, &unit, a.observation, &a.compiled),
                  ZCL_DEV_WARM_TU_HIT);
        ASSERT(tu_relocation_compile(b_root, map, no_switches, &b));
        enum zcl_dev_warm_tu_status expected = map && no_switches ? ZCL_DEV_WARM_TU_HIT : ZCL_DEV_WARM_TU_MISS;
        ASSERT(tu_relocation_restore(store, build, &unit, &b, expected));
        if (expected == ZCL_DEV_WARM_TU_HIT) {
            ASSERT(!memcmp(a.compiled.root, b.compiled.root, 32));
            ASSERT(tu_fixture_bytes_equal(a.object, b.object));
        }
        PASS();
    }
_test_next:
    zcl_action_root_result_free(&a.compiled);
    zcl_action_root_result_free(&b.compiled);
    zcl_compile_observation_close(a.observation);
    zcl_compile_observation_close(b.observation);
    return (int)failures;
}

static int test_indexed_duplicate_seal(const char *root)
{
    unsigned failures = 0;
    char live[PATH_MAX], first[PATH_MAX], rebuilt[PATH_MAX], next[PATH_MAX];
    char store[PATH_MAX], hint[PATH_MAX], hex[65];
    const uint8_t build[32] = {9};
    const char b_source[] = "int b(void) { return 0; }\n";
    struct tu_fixture original = {0}, duplicate = {0};
    snprintf(live, sizeof(live), "%s/duplicate-live", root);
    snprintf(first, sizeof(first), "%s/duplicate-first", root);
    snprintf(rebuilt, sizeof(rebuilt), "%s/duplicate-rebuilt", root);
    snprintf(next, sizeof(next), "%s/duplicate-next", root);
    snprintf(store, sizeof(store), "%s/duplicate-store", root);
    indexed_hint_path(store, build, "a.o", hint);
    TEST("duplicate TU seal recovers lost hints and refuses tampered sealed members") {
        ASSERT(indexed_snapshot(live, b_source) && indexed_snapshot(rebuilt, b_source) &&
               indexed_snapshot(next, b_source));
        ASSERT(tu_fixture_compile(live, "a.c", "a", &original));
        ASSERT_EQ(zcl_dev_warm_tu_seal_indexed(store, build, original.observation,
                                               &original.compiled), ZCL_DEV_WARM_TU_HIT);
        ASSERT(unlink(hint) == 0);
        ASSERT(rename(live, first) == 0 && rename(rebuilt, live) == 0);
        ASSERT(indexed_miss(store, build, &original));
        ASSERT(tu_fixture_compile(live, "a.c", "a", &duplicate));
        ASSERT(memcmp(original.compiled.root, duplicate.compiled.root, 32) == 0);
        ASSERT_EQ(zcl_dev_warm_tu_seal_indexed(store, build, duplicate.observation,
                                               &duplicate.compiled), ZCL_DEV_WARM_TU_HIT);
        ASSERT(rename(live, rebuilt) == 0 && rename(next, live) == 0);
        ASSERT_EQ(zcl_dev_warm_tu_restore_indexed(store, build, &duplicate.replay, true),
                  ZCL_DEV_WARM_TU_HIT);
        ASSERT(indexed_restore_matches(store, &original));
        ASSERT(rename(live, next) == 0 && rename(rebuilt, live) == 0);
        ASSERT(unlink(hint) == 0);

        zcl_hex_encode(original.compiled.root, 32, hex);
        const char *const members[] = {"unit.o", "unit.d", "manifest"};
        for (size_t i = 0; i < sizeof(members) / sizeof(members[0]); ++i) {
            char member[PATH_MAX], saved[PATH_MAX];
            uint8_t got[32];
            snprintf(member, sizeof(member), "%s/tu/%s/%s", store, hex, members[i]);
            snprintf(saved, sizeof(saved), "%s/saved-member", root);
            ASSERT(rename(member, saved) == 0 && write_fixture(member, "tampered", 8));
            ASSERT_EQ(zcl_dev_warm_tu_seal_indexed(store, build, duplicate.observation,
                                                   &duplicate.compiled), ZCL_DEV_WARM_TU_REFUSED);
            ASSERT(!zcl_dev_warm_tu_hint_read(store, build, "a.o", got));
            ASSERT(rename(saved, member) == 0);
        }
        PASS();
    }
_test_next:
    zcl_action_root_result_free(&original.compiled);
    zcl_action_root_result_free(&duplicate.compiled);
    zcl_compile_observation_close(original.observation);
    zcl_compile_observation_close(duplicate.observation);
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

#if defined(__linux__)
/* Exercise the relocatable warm TU directory pass through zcc. */
static const char source[] =
    "#include <stdcountof.h>\n#include \"unit.h\"\n"
    "int unit(void) { return (int)countof((int[2]){0}) + VALUE; }\n";
static const char header[] = "#define VALUE 1\n";
static const struct zcl_dev_warm_tu_epoch_unit unit = {"epoch", "unit.o", "unit.d", "unit.c"};
static const uint8_t build[32] = {1};

struct generation {
    char root[PATH_MAX - 128];
    char map[PATH_MAX];
    char object[PATH_MAX], dep[PATH_MAX];
    const char *argv[16];
};

static bool write_text(const char *root, const char *leaf, const char *text)
{
    char path[PATH_MAX];
    int n = snprintf(path, sizeof(path), "%s/%s", root, leaf);
    FILE *file = n > 0 && (size_t)n < sizeof(path) ? fopen(path, "wb") : NULL;
    if (!file) return false;
    size_t len = strlen(text);
    bool ok = fwrite(text, 1, len, file) == len;
    return fclose(file) == 0 && ok;
}

static bool generation_make(struct generation *g, const char *root, const char *name,
    const char *compiler)
{
    int n = snprintf(g->root, sizeof(g->root), "%s/%s", root, name);
    if (n <= 0 || (size_t)n >= sizeof(g->root)) return false;
    char epoch[PATH_MAX];
    snprintf(epoch, sizeof(epoch), "%s/epoch", g->root);
    snprintf(g->map, sizeof(g->map), "-ffile-prefix-map=%s=/zclassic23", g->root);
    snprintf(g->object, sizeof(g->object), "%s/epoch/unit.o", g->root);
    snprintf(g->dep, sizeof(g->dep), "%s/epoch/unit.d", g->root);
    const char *argv[] = {compiler, "-std=c23", "-g", g->map, "-gno-record-gcc-switches",
        "-MD", "-MP", "-MF", "epoch/unit.d", "-c", "unit.c", "-o", "epoch/unit.o",
        "-frandom-seed=unit.c", "-MT", "epoch/unit.o"};
    memcpy(g->argv, argv, sizeof(argv));
    return mkdir(g->root, 0700) == 0 && mkdir(epoch, 0700) == 0 &&
        write_text(g->root, "unit.c", source) && write_text(g->root, "unit.h", header);
}

static bool compile(const struct generation *g, const char *zcc,
    struct zcl_compile_observation **observation, struct zcl_action_root_result *compiled)
{
    struct zcl_action_root_result diagnostic;
    size_t argc = sizeof(g->argv) / sizeof(g->argv[0]);
    if (!zcl_compile_observation_begin(g->root, g->argv, argc, g->argv[8],
                                        observation, &diagnostic)) {
        fprintf(stderr, "warm TU observation: %s %s\n", diagnostic.miss, diagnostic.why);
        return false;
    }

    /* Keep the observer's cache bypass. The wrapper forwards the real driver
     * command and its observed environment to a fresh compile. */
    const char *command[ZCL_ACTION_ROOT_CHILD_ENV_MAX + 22] = {
        "/usr/bin/env", "-i", "ZCC_KEEP_SYSTEM_DEPS=1", "ZCC_VERIFIED=1",
    };
    size_t n = 4;
    const char *const *env = zcl_compile_observation_env(*observation);
    for (size_t i = 0; env[i]; ++i) command[n++] = env[i];
    command[n++] = zcc;
    const char *const *argv = zcl_compile_observation_argv(*observation);
    for (size_t i = 0; argv[i]; ++i) command[n++] = argv[i];
    command[n] = NULL;
    char log[4096] = {0};
    int rc = zcl_spawn_capture_merged_in_dir_observed(command, g->root, log, sizeof(log),
                                                      10000, NULL);
    if (zcl_compile_observation_finish(*observation, rc == 0, compiled)) return true;
    fprintf(stderr, "warm TU compile: %s %s\n%s\n", compiled->miss, compiled->why, log);
    return false;
}

static bool compile_root(const struct generation *g, const char *zcc, uint8_t root[32])
{
    struct zcl_compile_observation *observation = NULL;
    struct zcl_action_root_result result = {0};
    bool ok = compile(g, zcc, &observation, &result);
    if (ok) memcpy(root, result.root, 32);
    zcl_action_root_result_free(&result);
    zcl_compile_observation_close(observation);
    return ok;
}

static bool refuses_target(const struct generation *g, size_t argc)
{
    struct zcl_compile_observation *observation = NULL;
    struct zcl_action_root_result result = {0};
    bool begun = zcl_compile_observation_begin(g->root, g->argv, argc, g->argv[8],
                                               &observation, &result);
    bool refused = !begun && !observation && strcmp(result.miss, "argv_unrecognised") == 0;
    zcl_action_root_result_free(&result);
    zcl_compile_observation_close(observation);
    return refused;
}

static bool refuses_wrong_dep_target(struct generation g, const char *zcc)
{
    struct zcl_compile_observation *observation = NULL;
    struct zcl_action_root_result result = {0};
    bool begun = zcl_compile_observation_begin(g.root, g.argv, 16, g.argv[8],
                                               &observation, &result);
    uint8_t unused_root[32];
    g.argv[15] = "epoch/wrong.o";
    bool refused = begun && compile_root(&g, zcc, unused_root) &&
        !zcl_compile_observation_finish(observation, true, &result) &&
        strcmp(result.miss, "depfile_target_mismatch") == 0;
    if (!refused) fprintf(stderr, "wrong depfile target: %s %s\n", result.miss, result.why);
    zcl_action_root_result_free(&result);
    zcl_compile_observation_close(observation);
    return refused;
}

static int test_staged_targets(struct generation a, struct generation b, const char *zcc)
{
    unsigned failures = 0;
    uint8_t first[32], relocated[32], changed[32];
    TEST("Clang-23 staged outputs bind the published -MT target and header closure") {
        a.argv[8] = "epoch/staged-a.d";
        a.argv[12] = "epoch/staged-a.o";
        a.argv[15] = a.object;
        b.argv[8] = "epoch/staged-b.d";
        b.argv[12] = "epoch/staged-b.o";
        b.argv[15] = b.object;
        ASSERT(compile_root(&a, zcc, first));
        ASSERT(compile_root(&b, zcc, relocated) && memcmp(first, relocated, 32) == 0);
        b.argv[15] = "epoch/other.o";
        ASSERT(compile_root(&b, zcc, changed) && memcmp(relocated, changed, 32) != 0);
        b.argv[15] = b.object;
        ASSERT(write_text(b.root, "unit.h", "#define VALUE 3\n"));
        ASSERT(compile_root(&b, zcc, changed) && memcmp(relocated, changed, 32) != 0);
        ASSERT(write_text(b.root, "unit.h", header));
        b.argv[14] = "-MQ";
        ASSERT(compile_root(&b, zcc, changed) && memcmp(relocated, changed, 32) != 0);
        ASSERT(refuses_wrong_dep_target(b, zcc));
        PASS();
    }
    TEST("compile observation refuses malformed -MT operands") {
        ASSERT(refuses_target(&a, 15));
        a.argv[15] = "";
        ASSERT(refuses_target(&a, 16));
        a.argv[15] = "epoch/unit.o: unit.c";
        ASSERT(refuses_target(&a, 16));
        PASS();
    }
_test_next:
    return (int)failures;
}

static bool clang_23(char compiler[PATH_MAX])
{
    const char *cc = getenv("CC");
    const char *driver = cc ? strrchr(cc, ' ') : NULL;
    if (driver) cc = driver + 1;
    if (!cc || !realpath(cc, compiler)) return false;
    const char *argv[] = {compiler, "--version", NULL};
    char version[2048] = {0};
    return zcl_spawn_capture_merged_in_dir_observed(argv, NULL, version, sizeof(version),
                                                    10000, NULL) == 0 &&
        strncmp(version, "clang version 23.", sizeof("clang version 23.") - 1) == 0;
}

static bool dep_lists_system_header(const char *path)
{
    FILE *file = fopen(path, "r");
    if (!file) return false;
    char line[PATH_MAX];
    bool found = false;
    while (fgets(line, sizeof(line), file))
        if (strstr(line, "/include/stdcountof.h")) found = true;
    return fclose(file) == 0 && found;
}

static size_t read_fixture(const char *path, char *bytes, size_t cap)
{
    FILE *file = fopen(path, "rb");
    if (!file) return 0;
    size_t n = fread(bytes, 1, cap, file);
    bool complete = feof(file) && !ferror(file);
    return fclose(file) == 0 && complete ? n : 0;
}

static bool files_match(const char *a, const char *b)
{
    char left[16384], right[16384];
    size_t n = read_fixture(a, left, sizeof(left));
    return n && n == read_fixture(b, right, sizeof(right)) && memcmp(left, right, n) == 0;
}

#define RSP_ID "3333333333333333333333333333333333333333333333333333333333333333"
#define RSP_EPOCH "build/dev-obj/epochs/" RSP_ID

static bool rsp_donor_object(const char *root, const char *stem, const char *bytes)
{
    char path[PATH_MAX], dep[256];
    snprintf(path, sizeof(path), "%s/" RSP_EPOCH "/%s.o", root, stem);
    if (!write_fixture(path, bytes, strlen(bytes))) return false;
    snprintf(path, sizeof(path), "%s/" RSP_EPOCH "/%s.d", root, stem);
    snprintf(dep, sizeof(dep), RSP_EPOCH "/%s.o: %s.c\n", stem, stem);
    return write_fixture(path, dep, strlen(dep));
}

static bool rsp_fixture(const char *root, const struct dev_source_record *source)
{
    static const char *const dirs[] = {
        "", "/build", "/build/dev-proof", "/build/dev-obj", "/build/dev-obj/epochs",
        "/" RSP_EPOCH, "/store",
    };
    char path[PATH_MAX];
    for (size_t i = 0; i < sizeof(dirs) / sizeof(*dirs); ++i) {
        snprintf(path, sizeof(path), "%s%s", root, dirs[i]);
        if (mkdir(path, 0700) != 0) return false;
    }
    if (setenv("ZCL_DEV_PROOF_WARM_STORE", path, 1) != 0) return false;
    static const char plan[] = "BASE_GENERATION=" RSP_ID "\nDEV_OBJ_DIR=" RSP_EPOCH "\n";
    snprintf(path, sizeof(path), "%s/" ZCL_DEV_PROOF_PLAN_REL, root);
    struct zcl_dev_proof_build_identity_v1 build;
    if (!write_fixture(path, plan, sizeof(plan) - 1) ||
        !zcl_dev_proof_build_identity_v1_capture(root, &build, NULL, 0)) return false;
    if (!rsp_donor_object(root, "a", "first") || !rsp_donor_object(root, "b", "obj") ||
        !rsp_donor_object(root, "foreign", "foreign")) return false;
    snprintf(path, sizeof(path), "%s/" RSP_EPOCH, root);
    const struct zcl_dev_rootless_warm_epoch epoch = {
        {path, RSP_EPOCH}, RSP_ID, source->source_id, source->cas_root_sha3, &build,
    };
    struct zcl_dev_warm_tree_stats stats;
    return zcl_dev_rootless_warm_harvest(&epoch, true, &stats, NULL, 0) &&
        stats.harvested == 3;
}

static bool rsp_bundle(const char *root, const char *dest,
    const struct dev_source_record *source, const char *rsp, const char *expected)
{
    char path[PATH_MAX], phases[PATH_MAX], note[256];
    snprintf(path, sizeof(path), "%s/" RSP_EPOCH "/link-inputs.rsp", root);
    if (!write_fixture(path, rsp, strlen(rsp)) || mkdir(dest, 0700) != 0) return false;
    snprintf(phases, sizeof(phases), "%s/phases", dest);
    struct zcl_dev_rootless_warm_proof cache = {0};
    zcl_dev_rootless_warm_bundle(&cache, root, dest, source, phases, false);
    size_t len = read_fixture(phases, note, sizeof(note));
    if (len == strlen(expected) && memcmp(note, expected, len) == 0) return true;
    fprintf(stderr, "warm response phase expected %sactual: %.*s\n", expected, (int)len, note);
    return false;
}

static bool rsp_object(const char *root, const char *dest, const char *name, bool restored)
{
    char from[PATH_MAX], to[PATH_MAX];
    snprintf(from, sizeof(from), "%s/" RSP_EPOCH "/%s", root, name);
    snprintf(to, sizeof(to), "%s/" RSP_EPOCH "/%s", dest, name);
    return restored ? files_match(from, to) : access(to, F_OK) != 0;
}

static int test_warm_rsp(const char *root)
{
    char donor[PATH_MAX], mixed[PATH_MAX], empty[PATH_MAX], foreign[PATH_MAX], bad[PATH_MAX];
    snprintf(donor, sizeof(donor), "%s/rsp-donor", root);
    snprintf(mixed, sizeof(mixed), "%s/rsp-mixed", root);
    snprintf(empty, sizeof(empty), "%s/rsp-empty", root);
    snprintf(foreign, sizeof(foreign), "%s/rsp-foreign", root);
    snprintf(bad, sizeof(bad), "%s/rsp-bad", root);
    const struct dev_source_record source = {.source_id = RSP_ID, .cas_root_sha3 = RSP_ID};
    const char *const unrelated = RSP_EPOCH "-other/foreign.o\n";
    unsigned failures = 0;
    TEST("proof warm response files restore verified objects, count misses, and refuse tampering") {
        ASSERT(rsp_fixture(donor, &source));
        ASSERT(rsp_bundle(donor, mixed, &source,
            " \t" RSP_EPOCH "/a.o " RSP_EPOCH "/miss1.o\n"
            RSP_EPOCH "-other/foreign.o\t" RSP_EPOCH "/b.o\n" RSP_EPOCH "/miss2.o",
            "rootless_warm_seed=restored=2 missed=2\n"));
        ASSERT(rsp_object(donor, mixed, "a.o", true));
        ASSERT(rsp_object(donor, mixed, "b.o", true));
        ASSERT(rsp_object(donor, mixed, "foreign.o", false));
        ASSERT(rsp_bundle(donor, empty, &source, "", "rootless_warm_seed=restored=0 missed=0\n"));
        ASSERT(rsp_bundle(donor, foreign, &source, unrelated,
            "rootless_warm_seed=restored=0 missed=0\n"));
        ASSERT(warm_corrupt(donor));
        ASSERT(rsp_bundle(donor, bad, &source, RSP_EPOCH "/a.o " RSP_EPOCH "/b.o " RSP_EPOCH "/foreign.o\n",
            "rootless_warm_seed=tamper_refused=warm_tree_restore_refused\n"));
        ASSERT(rsp_object(donor, bad, "a.o", true));
        ASSERT(rsp_object(donor, bad, "b.o", false));
        ASSERT(rsp_object(donor, bad, "foreign.o", false));
        PASS();
    }
_test_next:
    return (int)failures;
}

static bool seed(const char *store, const uint8_t build_id[32], const struct generation *g,
    const struct zcl_action_root_request *action, size_t hits, size_t misses, size_t refused)
{
    const struct zcl_dev_warm_tu_epoch_seed row = {unit, action};
    struct zcl_dev_warm_tu_stats stats =
        zcl_dev_warm_tu_seed_epoch_dir(store, build_id, g->root, unit.epoch, &row, 1);
    if (stats.hits != hits || stats.misses != misses || stats.refused != refused) return false;
    if (hits) return true;
    struct stat st;
    return lstat(g->object, &st) != 0 && errno == ENOENT &&
        lstat(g->dep, &st) != 0 && errno == ENOENT;
}

static bool tamper_misses(const char *store, const struct generation *g,
    const struct zcl_action_root_request *action, const uint8_t digest[32], const char *leaf)
{
    char hex[65], entry[PATH_MAX], member[PATH_MAX], saved[PATH_MAX];
    zcl_hex_encode(digest, 32, hex);
    int n = snprintf(entry, sizeof(entry), "%s/tu-relocatable-v1/%s", store, hex);
    if (n <= 0 || (size_t)n >= sizeof(entry)) return false;
    int m = snprintf(member, sizeof(member), "%s/%s", entry, leaf);
    int s = snprintf(saved, sizeof(saved), "%s/saved", entry);
    if (m <= 0 || (size_t)m >= sizeof(member) || s <= 0 || (size_t)s >= sizeof(saved) ||
        rename(member, saved) != 0) return false;
    bool missed = write_text(entry, leaf, "tampered\n") &&
        chmod(member, 0600) == 0 && seed(store, build, g, action, 0, 1, 0);
    return rename(saved, member) == 0 && missed;
}
#define PUBLISH_ID "1111111111111111111111111111111111111111111111111111111111111111"
#define PUBLISH_EPOCH "obj/epochs/" PUBLISH_ID
static bool epoch_publisher_dirs(const struct generation *g)
{
    static const char session[] =
        "schema=zcl.build_epoch_session.v1\nsource_id=" PUBLISH_ID "\n"
        "complete=1\nmutation=" PUBLISH_ID "\ncompiler_id=" PUBLISH_ID "\n"
        "epoch=" PUBLISH_ID "\nprofile=test-fast-v2\nflags_sha256=" PUBLISH_ID "\n";
    static const char *const dirs[] = {"obj", "obj/epochs", PUBLISH_EPOCH};
    for (size_t i = 0; i < sizeof(dirs) / sizeof(dirs[0]); ++i) {
        char path[PATH_MAX];
        snprintf(path, sizeof(path), "%s/%s", g->root, dirs[i]);
        if (mkdir(path, 0700) != 0) return false;
    }
    return write_text(g->root, PUBLISH_EPOCH "/.build-session", session);
}
static bool epoch_publisher(const struct generation *g, const char *compiler, const char *zcc)
{
    char path[PATH_MAX], log[4096] = {0}, bytes[4096];
    if (!epoch_publisher_dirs(g)) return false;
    const char *argv[] = {"/usr/bin/env", "-i", "PATH=/usr/bin:/bin", "ZCC_VERIFIED=1",
        "ZCC_KEEP_SYSTEM_DEPS=0", zcc, "--epoch-object", "dep", PUBLISH_EPOCH "/unit.o",
        "unit.c", PUBLISH_ID, "1", PUBLISH_ID, PUBLISH_ID, PUBLISH_ID,
        PUBLISH_EPOCH "/.build-session", "--", compiler, "-std=c23", "-MMD", NULL};
    snprintf(path, sizeof(path), "%s/%s/unit.d", g->root, PUBLISH_EPOCH);
    if (zcl_spawn_capture_merged_in_dir_observed(argv, g->root, log, sizeof(log), 10000, NULL) != 0) {
        fprintf(stderr, "warm TU epoch publisher: %s\n", log);
        return false;
    }
    if (!read_fixture(path, bytes, sizeof(bytes)) || dep_lists_system_header(path)) return false;
    argv[4] = "ZCC_KEEP_SYSTEM_DEPS=1";
    argv[8] = PUBLISH_EPOCH "/system.o";
    snprintf(path, sizeof(path), "%s/%s/system.d", g->root, PUBLISH_EPOCH);
    int rc = zcl_spawn_capture_merged_in_dir_observed(argv, g->root, log, sizeof(log), 10000, NULL);
    if (rc != 0) fprintf(stderr, "warm TU epoch publisher: %s\n", log);
    return rc == 0 && dep_lists_system_header(path);
}
static bool ledger_epoch_compile(const struct generation *g, const char *zcc, const char *ledger,
    struct zcl_compile_observation **observer, struct zcl_action_root_result *compiled)
{
    const char *args[] = {g->argv[0], "-std=c23", "-g", g->map, "-gno-record-gcc-switches",
        "-MD", "-MP", "-MF", PUBLISH_EPOCH "/unit.d", "-MT", PUBLISH_EPOCH "/unit.o",
        "-c", "-o", PUBLISH_EPOCH "/unit.o", "unit.c"};
    if (!zcl_compile_observation_begin(g->root, args, sizeof(args) / sizeof(args[0]), args[8],
                                       observer, compiled)) return false;
    char observe_env[PATH_MAX + sizeof("ZCC_OBSERVE_LEDGER=")];
    snprintf(observe_env, sizeof(observe_env), "ZCC_OBSERVE_LEDGER=%s", ledger);
    const char *command[ZCL_ACTION_ROOT_CHILD_ENV_MAX + 30] = {
        "/usr/bin/env", "-i", observe_env, "ZCC_VERIFIED=1", "ZCC_KEEP_SYSTEM_DEPS=1",
    };
    size_t n = 5;
    const char *const *env = zcl_compile_observation_env(*observer);
    for (size_t i = 0; env[i]; ++i) command[n++] = env[i];
    const char *tail[] = {zcc, "--epoch-object", "dep", PUBLISH_EPOCH "/unit.o", "unit.c",
        PUBLISH_ID, "1", PUBLISH_ID, PUBLISH_ID, PUBLISH_ID, PUBLISH_EPOCH "/.build-session",
        "--", g->argv[0], "-std=c23", "-g", g->map, "-gno-record-gcc-switches", "-MMD", NULL};
    memcpy(command + n, tail, sizeof(tail));
    char log[4096] = {0};
    int rc = zcl_spawn_capture_merged_in_dir_observed(command, g->root, log, sizeof(log), 10000, NULL);
    if (zcl_compile_observation_finish(*observer, rc == 0, compiled)) return true;
    fprintf(stderr, "ledger epoch compile: %s %s\n%s\n", compiled->miss, compiled->why, log);
    return false;
}
static bool ledger_epoch_make_ready(const char *root, const char *object, const char *dep)
{
    return access(object, F_OK) != 0 && access(dep, F_OK) != 0 &&
        write_text(root, "Makefile", "all: $(EPOCH)/unit.o\n"
            "-include $(EPOCH)/unit.d\n$(EPOCH)/unit.o: unit.c\n\t@false\n") &&
        make_unit(root, "EPOCH=" PUBLISH_EPOCH, "-q") == 1;
}

static bool ledger_epoch_restore(const char *store, const struct generation *a,
    const struct generation *b, const char *ledger)
{
    char object_a[PATH_MAX], dep_a[PATH_MAX], object_b[PATH_MAX], dep_b[PATH_MAX];
    snprintf(object_a, sizeof(object_a), "%s/%s/unit.o", a->root, PUBLISH_EPOCH);
    snprintf(dep_a, sizeof(dep_a), "%s/%s/unit.d", a->root, PUBLISH_EPOCH);
    snprintf(object_b, sizeof(object_b), "%s/%s/unit.o", b->root, PUBLISH_EPOCH);
    snprintf(dep_b, sizeof(dep_b), "%s/%s/unit.d", b->root, PUBLISH_EPOCH);
    if (!ledger_epoch_make_ready(b->root, object_b, dep_b)) return false;
    struct zcl_dev_warm_tu_stats stats =
        zcl_dev_warm_tu_seed_epoch_from_ledger_replay(store, build, b->root,
                                                    PUBLISH_EPOCH, b->argv[0], ledger);
    if (stats.hits != 1 || stats.misses || stats.refused ||
        !files_match(object_a, object_b) || !files_match(dep_a, dep_b) ||
        make_unit(b->root, "EPOCH=" PUBLISH_EPOCH, "-s") != 0) {
        fprintf(stderr, "ledger epoch seed: hits=%zu misses=%zu refused=%zu\n",
                stats.hits, stats.misses, stats.refused);
        return false;
    }
    if (unlink(object_b) != 0 || unlink(dep_b) != 0 ||
        !write_text(b->root, "unit.h", "#define VALUE 2\n")) return false;
    stats = zcl_dev_warm_tu_seed_epoch_from_ledger_replay(store, build, b->root,
                                                        PUBLISH_EPOCH, b->argv[0], ledger);
    return !stats.hits && stats.misses == 1 && !stats.refused &&
        access(object_b, F_OK) != 0 && access(dep_b, F_OK) != 0;
}
static int test_ledger_epoch(const struct generation *a, const struct generation *b,
    const char *root, const char *zcc, const char *store)
{
    unsigned failures = 0;
    struct generation target;
    struct zcl_compile_observation *observer = NULL;
    struct zcl_action_root_result compiled = {0};
    char path[PATH_MAX], malformed[PATH_MAX], alias[PATH_MAX], through_alias[PATH_MAX];
    snprintf(path, sizeof(path), "%s/observations.jsonl", a->root);
    snprintf(malformed, sizeof(malformed), "%s/malformed.jsonl", a->root);
    TEST("automatic zcc ledger replay skips Make in a fresh checkout and misses a changed header") {
        ASSERT(generation_make(&target, root, "gen-ledger-replay", b->argv[0]));
        ASSERT(ledger_epoch_compile(a, zcc, path, &observer, &compiled));
        const struct zcl_dev_warm_tu_epoch_harvest row = {
            {PUBLISH_EPOCH, "unit.o", "unit.d", "unit.c"}, observer, &compiled,
        };
        struct zcl_dev_warm_tu_stats stats =
            zcl_dev_warm_tu_harvest_epoch_dir(store, build, a->root, PUBLISH_EPOCH, &row, 1);
        ASSERT_EQ(stats.hits, 1u);
        ASSERT(ledger_epoch_restore(store, a, &target, path));
        stats = zcl_dev_warm_tu_seed_epoch_from_ledger_replay(store, build, target.root,
                                                            PUBLISH_EPOCH, target.argv[0], malformed);
        ASSERT(stats.refused == 1 && !stats.hits && !stats.misses);
        ASSERT(write_text(a->root, "malformed.jsonl", "{broken\n{}\n"));
        stats = zcl_dev_warm_tu_seed_epoch_from_ledger_replay(store, build, target.root,
                                                            PUBLISH_EPOCH, target.argv[0], malformed);
        ASSERT(stats.refused == 2 && !stats.hits && !stats.misses);
        ASSERT(write_text(target.root, "unit.h", header));
        snprintf(alias, sizeof(alias), "%s/ledger-alias", target.root);
        ASSERT(symlink(a->root, alias) == 0);
        snprintf(through_alias, sizeof(through_alias), "%s/ledger-alias/observations.jsonl",
                 target.root);
        stats = zcl_dev_warm_tu_seed_epoch_from_ledger_replay(store, build, target.root,
                                                            PUBLISH_EPOCH, target.argv[0], through_alias);
        ASSERT(stats.refused == 1 && !stats.hits && !stats.misses);
        FILE *file = fopen(path, "ab");
        ASSERT(file);
        int written = fputs("{broken\n", file);
        int closed = fclose(file);
        ASSERT(written >= 0 && closed == 0);
        stats = zcl_dev_warm_tu_seed_epoch_from_ledger_replay(store, build, target.root,
                                                            PUBLISH_EPOCH, target.argv[0], path);
        ASSERT(stats.refused == 1 && !stats.hits && !stats.misses);
        ASSERT_EQ(make_unit(target.root, "EPOCH=" PUBLISH_EPOCH, "-q"), 1);
        PASS();
    }
_test_next:
    zcl_action_root_result_free(&compiled);
    zcl_compile_observation_close(observer);
    return (int)failures;
}
static bool ledger_fixture(const char *path)
{
    static const char format[] =
        "{\"schema\":\"%s\",\"cwd\":\"/work\",\"compiler\":\"/bin/cc\","
        "\"object\":\"%s\",\"depfile\":\"stage/unit.d\",\"source\":\"%s\","
        "\"published_object\":\"epoch/unit.o\",\"published_depfile\":\"epoch/unit.d\","
        "\"keep_system_deps\":%s,\"argv\":[\"cc\",\"-c\",%s]}\n";
    const char *schema = "zcl.zcc_compile_obs.v1";
    FILE *file = fopen(path, "wb");
    if (!file) return false;
    bool ok = fprintf(file, format, schema, "stage/unit.o", "first.c", "false", "\"first.c\"") > 0;
    ok &= fputs("{broken}\n", file) >= 0;
    ok &= fprintf(file, format, "other", "stage/unit.o", "wrong.c", "true", "\"wrong.c\"") > 0;
    ok &= fprintf(file, format, schema, "stage/unit.o", "../escape.c", "true", "\"unit.c\"") > 0;
    ok &= fprintf(file, format, schema, "stage/unit.o", "unit.c", "true", "\"../escape.c\"") > 0;
    ok &= fprintf(file, "%*s\n", 16 * 1024 + 1, "") > 0;
    ok &= fprintf(file, format, schema, "next/unit.o", "last.c", "true", "\"last.c\"") > 0;
    ok &= fprintf(file, format, schema, "wrong/unit.o", "unit.c", "false", "42") > 0;
    ok &= fputs("{", file) >= 0;
    return fclose(file) == 0 && ok;
}
static int test_ledger_reader(const char *root)
{
    unsigned failures = 0;
    char path[PATH_MAX], link[PATH_MAX], fifo[PATH_MAX];
    snprintf(path, sizeof(path), "%s/ledger.jsonl", root);
    snprintf(link, sizeof(link), "%s/ledger-link", root);
    snprintf(fifo, sizeof(fifo), "%s/ledger-fifo", root);
    struct zcl_dev_warm_tu_ledger ledger = {0};
    TEST("compile ledger skips corrupt rows, replaces duplicates, and refuses nonregular files") {
        ASSERT(ledger_fixture(path));
        ASSERT(symlink(path, link) == 0);
        ASSERT(mkfifo(fifo, 0600) == 0);
        ASSERT(!zcl_dev_warm_tu_ledger_load(link, &ledger));
        ASSERT(!zcl_dev_warm_tu_ledger_load(fifo, &ledger));
        ASSERT(!zcl_dev_warm_tu_ledger_load(root, &ledger));
        ASSERT(zcl_dev_warm_tu_ledger_load(path, &ledger));
        ASSERT_EQ(ledger.count, 1u);
        ASSERT_EQ(ledger.skipped, 7u);
        ASSERT(ledger.entries[0].keep_system_deps);
        ASSERT_STR_EQ(ledger.entries[0].object, "next/unit.o");
        ASSERT_STR_EQ(ledger.entries[0].argv[2], "last.c");
        PASS();
    }
_test_next:
    zcl_dev_warm_tu_ledger_free(&ledger);
    return (int)failures;
}
static int exercise(const char *root, const char *compiler, const char *zcc)
{
    unsigned failures = 0;
    struct generation a, b;
    char store[PATH_MAX], restored[PATH_MAX], restored_dep[PATH_MAX];
    struct zcl_compile_observation *observed_a = NULL, *observed_b = NULL;
    struct zcl_action_root_result compiled_a = {0}, compiled_b = {0};
    snprintf(store, sizeof(store), "%s/store", root);
    snprintf(restored, sizeof(restored), "%s/restored.o", root);
    snprintf(restored_dep, sizeof(restored_dep), "%s/restored.d", root);

    TEST("zcc Clang-23 epoch harvest and precompile gen-B seed verify objects and -MD dependencies") {
        ASSERT(mkdir(store, 0700) == 0);
        ASSERT(generation_make(&a, root, "gen-A", compiler));
        ASSERT(generation_make(&b, root, "gen-B-longer", compiler));
        ASSERT(compile(&a, zcc, &observed_a, &compiled_a) && dep_lists_system_header(a.dep));
        const struct zcl_dev_warm_tu_epoch_harvest row = {unit, observed_a, &compiled_a};
        struct zcl_dev_warm_tu_stats stats =
            zcl_dev_warm_tu_harvest_epoch_dir(store, build, a.root, unit.epoch, &row, 1);
        ASSERT_EQ(stats.hits, 1u);

        /* Both generations use the same pinned driver and child environment.
         * Only the actual intended argv and physical cwd differ. */
        struct zcl_action_root_request action = *zcl_compile_observation_request(observed_a);
        action.root = b.root;
        action.argv = b.argv;
        ASSERT(seed(store, build, &b, &action, 1, 0, 0));
        ASSERT(rename(b.object, restored) == 0 && rename(b.dep, restored_dep) == 0);
        ASSERT(compile(&b, zcc, &observed_b, &compiled_b));
        ASSERT(files_match(b.object, restored) && files_match(b.dep, restored_dep));
        ASSERT(memcmp(compiled_a.root, compiled_b.root, 32) == 0);
        ASSERT(unlink(b.object) == 0 && unlink(b.dep) == 0);
        const uint8_t other_build[32] = {2};
        ASSERT(seed(store, other_build, &b, &action, 0, 1, 0));
        ASSERT(write_text(b.root, "unit.c", "int unit(void) { return 9; }\n"));
        ASSERT(seed(store, build, &b, &action, 0, 1, 0));
        ASSERT(write_text(b.root, "unit.c", source));
        ASSERT(write_text(b.root, "unit.h", "#define VALUE 2\n"));
        ASSERT(seed(store, build, &b, &action, 0, 1, 0));
        ASSERT(write_text(b.root, "unit.h", header));
        ASSERT(tamper_misses(store, &b, &action, compiled_a.root, "unit.o"));
        ASSERT(tamper_misses(store, &b, &action, compiled_a.root, "unit.d"));
        ASSERT(seed(store, build, &b, &action, 1, 0, 0));
        PASS();
    }
    TEST("zcc epoch publisher retains system headers only with ZCC_KEEP_SYSTEM_DEPS enabled") {
        ASSERT(epoch_publisher(&a, compiler, zcc));
        PASS();
    }
    failures += (unsigned)test_staged_targets(a, b, zcc);
    failures += (unsigned)test_ledger_epoch(&a, &b, root, zcc, store);
_test_next:
    zcl_action_root_result_free(&compiled_a);
    zcl_action_root_result_free(&compiled_b);
    zcl_compile_observation_close(observed_a);
    zcl_compile_observation_close(observed_b);
    return (int)failures;
}

static bool trusted_ledger_path(const char *store, char path[PATH_MAX])
{
    char parent[PATH_MAX];
    int n = snprintf(parent, sizeof(parent), "%s/tu-recipes", store);
    if (n < 0 || (size_t)n >= sizeof(parent)) return false;
    DIR *dir = opendir(parent);
    if (!dir) return false;
    unsigned files = 0;
    struct dirent *entry;
    while ((entry = readdir(dir))) {
        if (entry->d_name[0] == '.') continue;
        ++files;
        n = snprintf(path, PATH_MAX, "%s/%s", parent, entry->d_name);
    }
    return closedir(dir) == 0 && files == 1 && n > 0 && n < PATH_MAX;
}

static bool candidate_write_denied(const char *worktree, const char *ledger, const char *alias)
{
    if (!write_text(worktree, "observations.jsonl", "{}\n") || symlink(ledger, alias) ||
        truncate(alias, 0) == 0 || (errno != EACCES && errno != EPERM) ||
        unlink(ledger) == 0 || (errno != EACCES && errno != EPERM)) return false;
    int fd = open(alias, O_WRONLY | O_TRUNC | O_CLOEXEC);
    if (fd < 0) return errno == EACCES || errno == EPERM;
    (void)close(fd);
    return false;
}

static bool candidate_ledger_tamper(const struct zcl_dev_proof_rootless_policy *policy,
    const char *worktree, const char *ledger)
{
    char alias[PATH_MAX];
    int n = snprintf(alias, sizeof(alias), "%s/ledger-alias", worktree);
    if (n < 0 || (size_t)n >= sizeof(alias)) return false;
    pid_t pid = fork();
    if (pid < 0) return false;
    if (pid == 0) {
        char why[256];
        if (!zcl_dev_proof_rootless_confine_child(policy, why, sizeof(why))) {
            fprintf(stderr, "trusted warm TU candidate confinement: %s\n", why);
            _exit(1);
        }
        _exit(candidate_write_denied(worktree, ledger, alias) ? 0 : 1);
    }
    int status;
    return waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

static bool trusted_seed_hit(const struct zcl_dev_warm_tu_producer *p,
    const struct generation *a, const struct generation *b)
{
    if (access(b->object, F_OK) == 0 || access(b->dep, F_OK) == 0 ||
        !write_text(b->root, "Makefile", "all: epoch/unit.o\n-include epoch/unit.d\n"
            "epoch/unit.o: unit.c\n\t@false\n") ||
        make_unit(b->root, "EPOCH=epoch", "-q") != 1) return false;
    struct zcl_dev_warm_tu_stats stats = zcl_dev_warm_tu_seed_produced(p);
    return stats.hits == 1 && !stats.misses && !stats.refused &&
        files_match(a->object, b->object) && files_match(a->dep, b->dep) &&
        make_unit(b->root, "EPOCH=epoch", "-q") == 0;
}

static bool trusted_seed_header_miss(const struct zcl_dev_warm_tu_producer *p,
    const struct generation *b)
{
    if (unlink(b->object) || unlink(b->dep) ||
        !write_text(b->root, "unit.h", "#define VALUE 2\n")) return false;
    struct zcl_dev_warm_tu_stats stats = zcl_dev_warm_tu_seed_produced(p);
    return !stats.hits && stats.misses == 1 && !stats.refused &&
        access(b->object, F_OK) != 0 && access(b->dep, F_OK) != 0 &&
        make_unit(b->root, "EPOCH=epoch", "-q") == 1;
}

static bool trusted_failed_batch(const struct zcl_dev_warm_tu_producer *p,
    const struct generation *g, const char *ledger)
{
    char before[16384], after[16384];
    const struct zcl_dev_warm_tu_recipe recipe = {unit, g->argv, 16};
    const struct zcl_dev_warm_tu_recipe duplicate[] = {recipe, recipe};
    if (!zcl_dev_warm_tu_produce(p, &recipe, 1)) return false;
    size_t n = read_fixture(ledger, before, sizeof(before));
    return n && !zcl_dev_warm_tu_produce(p, duplicate, 2) &&
        access(g->object, F_OK) == 0 && access(g->dep, F_OK) == 0 &&
        n == read_fixture(ledger, after, sizeof(after)) && !memcmp(before, after, n);
}

static int test_trusted_producer(const char *root, const char *compiler)
{
    unsigned failures = 0;
    struct generation a, b;
    char store[PATH_MAX], ledger[PATH_MAX];
    snprintf(store, sizeof(store), "%s/trusted-store", root);
    struct zcl_dev_proof_rootless_policy policy = {.scratch_rw_dir = a.root};
    struct zcl_dev_warm_tu_producer producer = {store, a.root, unit.epoch, compiler, build, &policy};
    const struct zcl_dev_warm_tu_recipe recipe = {unit, a.argv, 16};
    TEST("trusted warm TU producer publishes private recipes and replays only verified outputs") {
        ASSERT(mkdir(store, 0700) == 0);
        ASSERT(generation_make(&a, root, "trusted-A", compiler));
        ASSERT(generation_make(&b, root, "trusted-B", compiler));
        policy.extra_rw_dir = store;
        ASSERT(!zcl_dev_warm_tu_produce(&producer, &recipe, 1));
        policy.extra_rw_dir = NULL;
        ASSERT(zcl_dev_warm_tu_produce(&producer, &recipe, 1));
        ASSERT(dep_lists_system_header(a.dep));
        ASSERT(trusted_ledger_path(store, ledger));
        struct stat st;
        ASSERT(lstat(ledger, &st) == 0 && S_ISREG(st.st_mode) &&
            (st.st_mode & 07777) == 0600 && st.st_uid == geteuid());
        if (zcl_dev_proof_rootless_available()) {
            ASSERT(candidate_ledger_tamper(&policy, a.root, ledger));
            fprintf(stderr, "trusted warm TU: Landlock denied candidate ledger writes\n");
        } else {
            fprintf(stderr, "SKIP trusted warm TU Landlock tamper case: confinement unavailable\n");
        }
        policy.scratch_rw_dir = b.root;
        producer.worktree = b.root;
        ASSERT(trusted_seed_hit(&producer, &a, &b));
        ASSERT(trusted_seed_header_miss(&producer, &b));
        ASSERT(trusted_failed_batch(&producer, &b, ledger));
        PASS();
    }
_test_next:
    return (int)failures;
}

static int test_warm_tu_seed_bridge(const char *root, const char *compiler)
{
    unsigned failures = 0;
    static const struct zcl_dev_warm_tu_epoch_unit second = {
        "epoch", "second.o", "second.d", "second.c",
    };
    static const char second_source[] =
        "#include <stdcountof.h>\n#include \"unit.h\"\n"
        "int second(void) { return (int)countof((int[2]){0}) - VALUE; }\n";
    char store[PATH_MAX], empty[PATH_MAX], ledger[PATH_MAX];
    char b_second_object[PATH_MAX], b_second_dep[PATH_MAX];
    struct generation a, b, second_recipe;
    struct zcl_dev_proof_build_identity_v1 identity = {
        .compiler = {3}, .flags = {4}, .environment = {5}, .build_graph = {6}};
    struct zcl_dev_proof_build_identity_v1 other = identity;
    uint8_t system_id[32];
    struct zcl_dev_proof_rootless_policy policy = {0};
    snprintf(store, sizeof(store), "%s/bridge-store", root);
    snprintf(empty, sizeof(empty), "%s/bridge-empty", root);
    TEST("rootless warm TU seed bridge replays a produced ledger and is a no-op without one") {
        ASSERT(zcl_dev_rootless_warm_build_system_id(&identity, system_id));
        ASSERT(mkdir(store, 0700) == 0 && mkdir(empty, 0700) == 0);
        ASSERT(generation_make(&a, root, "bridge-A", compiler));
        ASSERT(generation_make(&b, root, "bridge-B", compiler));
        ASSERT(write_text(a.root, "second.c", second_source));
        ASSERT(write_text(b.root, "second.c", second_source));
        snprintf(b_second_object, sizeof(b_second_object), "%s/epoch/second.o", b.root);
        snprintf(b_second_dep, sizeof(b_second_dep), "%s/epoch/second.d", b.root);
        second_recipe = a;
        snprintf(second_recipe.object, sizeof(second_recipe.object), "%s/epoch/second.o", a.root);
        snprintf(second_recipe.dep, sizeof(second_recipe.dep), "%s/epoch/second.d", a.root);
        const char *argv[16] = {compiler, "-std=c23", "-g", a.map,
            "-gno-record-gcc-switches", "-MD", "-MP", "-MF", "epoch/second.d",
            "-c", "second.c", "-o", "epoch/second.o", "-frandom-seed=second.c",
            "-MT", "epoch/second.o"};
        memcpy(second_recipe.argv, argv, sizeof(argv));

        policy.scratch_rw_dir = a.root;
        const struct zcl_dev_warm_tu_producer producer = {
            store, a.root, "epoch", compiler, system_id, &policy,
        };
        const struct zcl_dev_warm_tu_recipe recipes[2] = {
            {unit, a.argv, 16}, {second, second_recipe.argv, 16},
        };
        ASSERT(zcl_dev_warm_tu_produce(&producer, recipes, 2));
        ASSERT(trusted_ledger_path(store, ledger));

        policy.scratch_rw_dir = b.root;
        struct zcl_dev_warm_tu_stats stats = zcl_dev_rootless_warm_seed_tu(
            store, b.root, "epoch", compiler, &identity, &policy);
        ASSERT_EQ(stats.hits, 2u);
        ASSERT_EQ(stats.misses, 0u);
        ASSERT_EQ(stats.refused, 0u);
        ASSERT(files_match(a.object, b.object) && files_match(a.dep, b.dep));
        ASSERT(files_match(second_recipe.object, b_second_object));
        ASSERT(files_match(second_recipe.dep, b_second_dep));

        /* One modified source: that TU misses, the unchanged TU restores. */
        ASSERT(unlink(b.object) == 0 && unlink(b.dep) == 0);
        ASSERT(unlink(b_second_object) == 0 && unlink(b_second_dep) == 0);
        ASSERT(write_text(b.root, "second.c", "int second(void) { return 7; }\n"));
        stats = zcl_dev_rootless_warm_seed_tu(store, b.root, "epoch", compiler,
                                              &identity, &policy);
        ASSERT_EQ(stats.hits, 1u);
        ASSERT_EQ(stats.misses, 1u);
        ASSERT_EQ(stats.refused, 0u);
        ASSERT(files_match(a.object, b.object));
        ASSERT(access(b_second_object, F_OK) != 0 && access(b_second_dep, F_OK) != 0);

        /* No ledger, a different build identity, or a tampered ledger: a
         * zeroed no-op that never restores anything. */
        ASSERT(unlink(b.object) == 0 && unlink(b.dep) == 0);
        stats = zcl_dev_rootless_warm_seed_tu(empty, b.root, "epoch", compiler,
                                              &identity, &policy);
        ASSERT(!stats.hits && !stats.misses && !stats.refused);
        other.flags[0] ^= 1u;
        stats = zcl_dev_rootless_warm_seed_tu(store, b.root, "epoch", compiler,
                                              &other, &policy);
        ASSERT(!stats.hits && !stats.misses && !stats.refused);
        ASSERT(chmod(ledger, 0644) == 0);
        stats = zcl_dev_rootless_warm_seed_tu(store, b.root, "epoch", compiler,
                                              &identity, &policy);
        ASSERT(!stats.hits && !stats.misses && !stats.refused);
        ASSERT(access(b.object, F_OK) != 0 && access(b.dep, F_OK) != 0);
        PASS();
    }
_test_next:
    return (int)failures;
}

/* Incremental producer-merge fixture: three TUs (a, b, c) in one epoch. */
static const struct zcl_dev_warm_tu_epoch_unit merge_units[] = {
    {"epoch", "a.o", "a.d", "a.c"},
    {"epoch", "b.o", "b.d", "b.c"},
    {"epoch", "c.o", "c.d", "c.c"},
};
static const char *const merge_unit_args[][3] = {
    {"epoch/a.d", "a.c", "epoch/a.o"},
    {"epoch/b.d", "b.c", "epoch/b.o"},
    {"epoch/c.d", "c.c", "epoch/c.o"},
};
static const char *const merge_seeds[] = {
    "-frandom-seed=a.c", "-frandom-seed=b.c", "-frandom-seed=c.c",
};
static const char merge_a_source[] = "#include \"unit.h\"\nint a(void) { return VALUE; }\n";
static const char merge_b_v1[] = "#include \"unit.h\"\nint b(void) { return VALUE; }\n";
static const char merge_b_v2[] = "#include \"unit.h\"\nint b(void) { return VALUE + 1; }\n";
static const char merge_c_source[] = "#include \"unit.h\"\nint c(void) { return VALUE + 2; }\n";

static void merge_recipe(struct zcl_dev_warm_tu_recipe *recipe, const char *argv[16],
    const char *compiler, const char *map, size_t unit)
{
    static const char *const fixed[] = {"-std=c23", "-g",
        "-gno-record-gcc-switches", "-MD", "-MP", "-MF", "-c", "-o", "-MT"};
    argv[0] = compiler;
    argv[1] = fixed[0];
    argv[2] = fixed[1];
    argv[3] = map;
    argv[4] = fixed[2];
    argv[5] = fixed[3];
    argv[6] = fixed[4];
    argv[7] = fixed[5];
    argv[8] = merge_unit_args[unit][0];
    argv[9] = fixed[6];
    argv[10] = merge_unit_args[unit][1];
    argv[11] = fixed[7];
    argv[12] = merge_unit_args[unit][2];
    argv[13] = merge_seeds[unit];
    argv[14] = fixed[8];
    argv[15] = merge_unit_args[unit][2];
    *recipe = (struct zcl_dev_warm_tu_recipe){merge_units[unit], argv, 16};
}

static bool merge_worktree(const char *path, const char *b_source, bool with_c)
{
    char epoch[PATH_MAX];
    int n = snprintf(epoch, sizeof(epoch), "%s/epoch", path);
    return n > 0 && (size_t)n < sizeof(epoch) && mkdir(path, 0700) == 0 &&
        mkdir(epoch, 0700) == 0 && write_text(path, "unit.h", header) &&
        write_text(path, "a.c", merge_a_source) &&
        write_text(path, "b.c", b_source) &&
        (!with_c || write_text(path, "c.c", merge_c_source));
}

static bool merge_unlink_output(const char *work, size_t unit)
{
    char object[PATH_MAX], dep[PATH_MAX];
    int o = snprintf(object, sizeof(object), "%s/%s", work, merge_unit_args[unit][2]);
    int d = snprintf(dep, sizeof(dep), "%s/%s", work, merge_unit_args[unit][0]);
    return o > 0 && (size_t)o < sizeof(object) && d > 0 && (size_t)d < sizeof(dep) &&
        unlink(object) == 0 && unlink(dep) == 0;
}

static bool merge_unlink_outputs(const char *work, size_t count)
{
    for (size_t u = 0; u < count; ++u)
        if (!merge_unlink_output(work, u)) return false;
    return true;
}

static const struct zcl_dev_warm_tu_ledger_entry *merge_find_row(
    const struct zcl_dev_warm_tu_ledger *ledger, size_t unit)
{
    for (size_t i = 0; i < ledger->count; ++i)
        if (!strcmp(ledger->entries[i].object, merge_unit_args[unit][2]))
            return &ledger->entries[i];
    return NULL;
}

static bool merge_objects_match(const char *from, const char *to, size_t count)
{
    for (size_t u = 0; u < count; ++u) {
        char left[PATH_MAX], right[PATH_MAX];
        int l = snprintf(left, sizeof(left), "%s/%s", from, merge_unit_args[u][2]);
        int r = snprintf(right, sizeof(right), "%s/%s", to, merge_unit_args[u][2]);
        if (l <= 0 || (size_t)l >= sizeof(left) || r <= 0 || (size_t)r >= sizeof(right) ||
            !files_match(left, right)) return false;
    }
    return true;
}

static bool merge_ledger_bytes(const char *path, const char *before, size_t len)
{
    char after[16384];
    size_t n = read_fixture(path, after, sizeof(after));
    return n == len && !memcmp(before, after, len);
}

static int test_trusted_merge_refusals(struct zcl_dev_warm_tu_producer *producer,
    struct zcl_dev_proof_rootless_policy *policy, struct zcl_dev_warm_tu_ledger *loaded,
    const char *ledger, const char *work, const struct zcl_dev_warm_tu_recipe *initial,
    const struct zcl_dev_warm_tu_recipe *delta)
{
    unsigned failures = 0;
    TEST("producer merge fails closed and preserves the prior ledger byte-for-byte") {
        char before[16384];
        size_t n = read_fixture(ledger, before, sizeof(before));
        const struct zcl_dev_warm_tu_ledger_entry *kept = merge_find_row(loaded, 0);
        ASSERT(n && kept);
        policy->scratch_rw_dir = work;
        producer->worktree = work;
        /* An uncompilable delta fails after the kept row was staged. */
        ASSERT(merge_unlink_output(work, 1));
        ASSERT(write_text(work, "b.c", "#error merge refusal\n"));
        ASSERT(!zcl_dev_warm_tu_produce_merge(producer, kept, 1, &delta[0], 1, 0));
        ASSERT(merge_ledger_bytes(ledger, before, n));
        struct zcl_dev_warm_tu_ledger_entry wrong = *kept;
        wrong.compiler = "/nonexistent-compiler";
        ASSERT(!zcl_dev_warm_tu_produce_merge(producer, &wrong, 1, NULL, 0, 0));
        ASSERT(merge_ledger_bytes(ledger, before, n));
        wrong = *kept;
        wrong.published_object = "other-epoch/a.o";
        ASSERT(!zcl_dev_warm_tu_produce_merge(producer, &wrong, 1, NULL, 0, 0));
        ASSERT(merge_ledger_bytes(ledger, before, n));
        struct zcl_dev_warm_tu_producer elsewhere = *producer;
        elsewhere.epoch = "other-epoch";
        ASSERT(!zcl_dev_warm_tu_produce_merge(&elsewhere, kept, 1, NULL, 0, 0));
        ASSERT(merge_ledger_bytes(ledger, before, n));
        /* A fresh recipe for a retained output is a duplicate target. */
        ASSERT(!zcl_dev_warm_tu_produce_merge(producer, kept, 1, &initial[0], 1, 0));
        ASSERT(merge_ledger_bytes(ledger, before, n));
        ASSERT(write_text(work, "b.c", merge_b_v2));
        struct zcl_dev_warm_tu_recipe twice[2] = {delta[0], delta[0]};
        ASSERT(!zcl_dev_warm_tu_produce_merge(producer, NULL, 0, twice, 2, 0));
        ASSERT(merge_ledger_bytes(ledger, before, n));
        struct zcl_dev_warm_tu_ledger_entry kept_twice[2] = {*kept, *kept};
        ASSERT(!zcl_dev_warm_tu_produce_merge(producer, kept_twice, 2, NULL, 0, 0));
        ASSERT(merge_ledger_bytes(ledger, before, n));
        ASSERT(!zcl_dev_warm_tu_produce_merge(producer, NULL, 1, NULL, 0, 0));
        ASSERT(!zcl_dev_warm_tu_produce_merge(producer, kept, 0, NULL, 0, 0));
        ASSERT(merge_ledger_bytes(ledger, before, n));
        PASS();
    }
_test_next:
    return (int)failures;
}

static bool merge_only_a(const struct zcl_dev_warm_tu_ledger *ledger)
{
    return ledger->count == 1 && merge_find_row(ledger, 0) &&
        !merge_find_row(ledger, 1) && !merge_find_row(ledger, 2);
}

static int test_trusted_merge(const char *root, const char *compiler)
{
    unsigned failures = 0;
    char store[PATH_MAX], work[PATH_MAX], seed[PATH_MAX], ledger[PATH_MAX];
    char map[PATH_MAX + 32];
    snprintf(store, sizeof(store), "%s/merge-store", root);
    snprintf(work, sizeof(work), "%s/merge-work", root);
    snprintf(seed, sizeof(seed), "%s/merge-seed", root);
    snprintf(map, sizeof(map), "-ffile-prefix-map=%s=/zclassic23", work);
    struct zcl_dev_proof_rootless_policy policy = {.scratch_rw_dir = work};
    struct zcl_dev_warm_tu_producer producer = {store, work, "epoch", compiler, build, &policy};
    struct zcl_dev_warm_tu_ledger loaded = {0};
    const char *argv_a[16], *argv_b[16], *argv_c[16];
    struct zcl_dev_warm_tu_recipe initial[2], delta[2];
    merge_recipe(&initial[0], argv_a, compiler, map, 0);
    merge_recipe(&initial[1], argv_b, compiler, map, 1);
    merge_recipe(&delta[0], argv_b, compiler, map, 1);
    merge_recipe(&delta[1], argv_c, compiler, map, 2);
    TEST("incremental producer merge retains kept rows, seals deltas and restores all three") {
        ASSERT(mkdir(store, 0700) == 0);
        ASSERT(merge_worktree(work, merge_b_v1, false));
        ASSERT(zcl_dev_warm_tu_produce(&producer, initial, 2));
        ASSERT(trusted_ledger_path(store, ledger));
        ASSERT(zcl_dev_warm_tu_ledger_load(ledger, &loaded) && loaded.count == 2);
        const struct zcl_dev_warm_tu_ledger_entry *kept = merge_find_row(&loaded, 0);
        ASSERT(kept);
        /* Only fresh delta outputs must be absent before recapture. */
        ASSERT(merge_unlink_output(work, 1));
        ASSERT(write_text(work, "b.c", merge_b_v2) && write_text(work, "c.c", merge_c_source));
        ASSERT(zcl_dev_warm_tu_produce_merge(&producer, kept, 1, delta, 2, 2));
        zcl_dev_warm_tu_ledger_free(&loaded);
        ASSERT(zcl_dev_warm_tu_ledger_load(ledger, &loaded) && loaded.count == 3);
        ASSERT(merge_find_row(&loaded, 0) && merge_find_row(&loaded, 1) &&
               merge_find_row(&loaded, 2));
        ASSERT(merge_worktree(seed, merge_b_v2, true));
        policy.scratch_rw_dir = seed;
        producer.worktree = seed;
        struct zcl_dev_warm_tu_stats stats = zcl_dev_warm_tu_seed_produced(&producer);
        ASSERT(stats.hits == 3 && !stats.misses && !stats.refused);
        ASSERT(merge_objects_match(work, seed, 3));
        PASS();
    }
    TEST("producer merge prunes outputs omitted from the kept rows") {
        const struct zcl_dev_warm_tu_ledger_entry *kept = merge_find_row(&loaded, 0);
        ASSERT(kept);
        ASSERT(zcl_dev_warm_tu_produce_merge(&producer, kept, 1, NULL, 0, 0));
        zcl_dev_warm_tu_ledger_free(&loaded);
        ASSERT(zcl_dev_warm_tu_ledger_load(ledger, &loaded) && merge_only_a(&loaded));
        char bytes[16384];
        size_t n = read_fixture(ledger, bytes, sizeof(bytes));
        ASSERT(n && !strstr(bytes, "epoch/b.o") && !strstr(bytes, "epoch/c.o"));
        ASSERT(merge_unlink_outputs(seed, 3));
        struct zcl_dev_warm_tu_stats stats = zcl_dev_warm_tu_seed_produced(&producer);
        ASSERT(stats.hits == 1 && !stats.misses && !stats.refused);
        PASS();
    }
    failures += (unsigned)test_trusted_merge_refusals(&producer, &policy, &loaded,
        ledger, work, initial, delta);
_test_next:
    zcl_dev_warm_tu_ledger_free(&loaded);
    return (int)failures;
}

static int test_warm_tu_zcc(void)
{
    int test_warm_tu_harvest_cases(void);
    char compiler[PATH_MAX], zcc[PATH_MAX], root[PATH_MAX - 150];
    if (!clang_23(compiler)) {
        fprintf(stderr, "SKIP warm TU zcc cases: CC must resolve to Clang 23\n");
        return 0;
    }
    if (!realpath("build/bin/zcc", zcc)) {
        fprintf(stderr, "warm TU epoch test requires build/bin/zcc\n");
        return 1;
    }
    const char *state = getenv("XDG_STATE_HOME");
    char saved[PATH_MAX];
    if (state && strlen(state) >= sizeof(saved)) return 1;
    if (state) memcpy(saved, state, strlen(state) + 1);
    bool had_state = state != NULL;
    test_make_tmpdir(root, sizeof(root), "warm_tu_index", "epoch");
    int failures = 1;
    if (setenv("XDG_STATE_HOME", root, 1) == 0) {
        failures = exercise(root, compiler, zcc);
        failures += test_trusted_producer(root, compiler);
        failures += test_warm_tu_seed_bridge(root, compiler);
        failures += test_trusted_merge(root, compiler);
        failures += test_warm_tu_harvest_cases();
        int rc = had_state ? setenv("XDG_STATE_HOME", saved, 1) : unsetenv("XDG_STATE_HOME");
        failures += rc != 0;
    }
    return failures + (test_rm_rf_recursive(root) != 0);
}

static bool proof_cold_environment(void)
{
    return unsetenv("ZCL_DEV_PROOF_WARM_STORE") == 0 &&
        setenv("GIT_OPTIONAL_LOCKS", "0", 1) == 0 &&
        setenv("ZCC_KEEP_SYSTEM_DEPS", "1", 1) == 0 &&
        setenv("ZCC_OBSERVE_LEDGER", "/caller-ledger.jsonl", 1) == 0 &&
        zcl_dev_proof_test_prepare_environment() &&
        getenv("GIT_OPTIONAL_LOCKS") == NULL &&
        getenv("ZCC_KEEP_SYSTEM_DEPS") == NULL &&
        getenv("ZCC_OBSERVE_LEDGER") == NULL;
}

static int test_warm_proof_environment(void)
{
    unsigned failures = 0;
    TEST("proof worker clears caller ledger and optional Git locks, enabling system deps only for a warm store") {
        pid_t child = fork();
        ASSERT(child >= 0);
        if (child == 0) {
            bool ok = proof_cold_environment() &&
                setenv("ZCL_DEV_PROOF_WARM_STORE", "armed", 1) == 0 &&
                setenv("ZCC_OBSERVE_LEDGER", "/caller-ledger.jsonl", 1) == 0 &&
                zcl_dev_proof_test_prepare_environment();
            const char *keep = getenv("ZCC_KEEP_SYSTEM_DEPS");
            _exit(ok && keep && strcmp(keep, "1") == 0 &&
                  getenv("ZCC_OBSERVE_LEDGER") == NULL ? 0 : 1);
        }
        int status;
        ASSERT(waitpid(child, &status, 0) == child);
        ASSERT(WIFEXITED(status) && WEXITSTATUS(status) == 0);
        PASS();
    }
_test_next:
    return (int)failures;
}
#endif

int test_dev_proof_rootless_cache(void)
{
    int failures = test_epoch_depfile();
#if !defined(_WIN32)
    char root[PATH_MAX - 150];
    test_make_tmpdir(root, sizeof(root), "rootless_cache", "roundtrip");
    if (setenv("XDG_STATE_HOME", root, 1) != 0) {
        failures++;
        goto cleanup;
    }
#if defined(__linux__)
    failures += test_warm(root);
    failures += test_warm_tu_build_system_id();
    failures += test_warm_tu(root);
    failures += test_warm_tu_batch(root);
    failures += test_warm_tu_c23_roundtrip(root);
    failures += test_indexed_warm_tu(root);
    failures += test_warm_tu_epoch(root);
    failures += test_warm_tu_relocation_policy(root);
    failures += test_warm_tu_relocation(root, "mapped", true, true);
    failures += test_warm_tu_relocation(root, "unmapped", false, true);
    failures += test_warm_tu_relocation(root, "recording", true, false);
    failures += test_indexed_duplicate_seal(root);
    failures += test_warm_make(root);
    failures += test_warm_rsp(root);
    failures += test_warm_tu_zcc();
    failures += test_ledger_reader(root);
    failures += test_warm_proof_environment();
#endif
    failures += cache_test_mmr(root);
    (void)unsetenv("ZCL_DEV_PROOF_WARM_STORE");
    (void)unsetenv("XDG_STATE_HOME");
cleanup:
    failures += test_rm_rf_recursive(root) != 0;
#endif
    return failures;
}
