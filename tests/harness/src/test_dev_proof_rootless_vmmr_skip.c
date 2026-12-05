/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#if !defined(_WIN32) && !defined(_DEFAULT_SOURCE)
#define _DEFAULT_SOURCE
#endif
#include "test/test_core.h"
#include "dev_proof_rootless_vmmr_skip.h"
#include "base/hex.h"
#include <stdlib.h>

#if !defined(_WIN32)
#include <fcntl.h>

static bool flip_byte(const char *path, off_t offset)
{
    int fd = open(path, O_RDWR | O_CLOEXEC);
    uint8_t byte = 0;
    if (fd < 0) return false;
    bool ok = pread(fd, &byte, 1, offset) == 1;
    byte ^= 1u;
    ok = ok && pwrite(fd, &byte, 1, offset) == 1;
    return close(fd) == 0 && ok;
}

static bool tamper_first_leaf(const char *dir)
{
    struct zcl_dev_vmmr_chain chain;
    if (!zcl_dev_vmmr_load(dir, &chain, NULL, 0)) return false;
    char hex[65], object[PATH_MAX];
    bool ok = chain.leaf_count != 0;
    if (ok) {
        zcl_hex_encode(chain.roots, 32, hex);
        int n = snprintf(object, sizeof(object), "%s/objects/.zvcs/objects/%.2s/%s", dir, hex, hex + 2);
        ok = n > 0 && (size_t)n < sizeof(object) && chmod(object, 0600) == 0 && flip_byte(object, 10);
    }
    zcl_dev_vmmr_release(&chain);
    return ok;
}

static int parent_vmmr_tamper(const char *root)
{
    char path[PATH_MAX], why[128];
    struct zcl_dev_rootless_vmmr_group groups[] = {
        {.name = "test_first", .key = {1}},
        {.name = "test_second", .key = {2}},
    };
    struct zcl_dev_rootless_vmmr_pin head;
    unsigned failures = 0;
    TEST("parent admission refuses corrupt history and a corrupt or rolled-back pin") {
        ASSERT(setenv(ZCL_DEV_VMMR_SKIP_ENV, "1", 1) == 0);
        ASSERT(zcl_dev_rootless_vmmr_select_skips("source", groups, 2, &head, why, sizeof(why)) == 1);
        snprintf(path, sizeof(path), "%s/%s/%s", root, ZCL_DEV_VMMR_PARENT_DIR, ZCL_DEV_ROOTLESS_VMMR_PIN);
        ASSERT(flip_byte(path, 0));
        ASSERT(zcl_dev_rootless_vmmr_select_skips("source", groups, 2, &head, why, sizeof(why)) == 0);
        ASSERT(!groups[0].skipped && !groups[1].skipped && !head.leaf_count);
        ASSERT(!zcl_dev_rootless_vmmr_issue_parent_leaves(groups, 2, true, true, &head, why, sizeof(why)));
        ASSERT(flip_byte(path, 0) && flip_byte(path, 32));
        ASSERT(zcl_dev_rootless_vmmr_select_skips("source", groups, 2, &head, why, sizeof(why)) == 0);
        ASSERT(flip_byte(path, 32));
        ASSERT(zcl_dev_rootless_vmmr_select_skips("source", groups, 2, &head, why, sizeof(why)) == 1);
        snprintf(path, sizeof(path), "%s/%s/chain.log", root, ZCL_DEV_VMMR_PARENT_DIR);
        ASSERT(flip_byte(path, 0));
        ASSERT(zcl_dev_rootless_vmmr_select_skips("source", groups, 2, &head, why, sizeof(why)) == 0);
        ASSERT(!groups[0].skipped && !groups[1].skipped && !head.leaf_count);
        ASSERT(flip_byte(path, 0));
        snprintf(path, sizeof(path), "%s/%s", root, ZCL_DEV_VMMR_PARENT_DIR);
        ASSERT(tamper_first_leaf(path));
        ASSERT(zcl_dev_rootless_vmmr_select_skips("source", groups, 2, &head, why, sizeof(why)) == 0);
        ASSERT(!strcmp(why, "verdict_parent_leaf_invalid"));
        PASS();
    }
_test_next:;
    return (int)failures;
}

static bool fixture_log(const char *path)
{
    FILE *log = fopen(path, "w");
    if (!log) return false;
    bool ok = fputs("SUITE VERDICT mode=off load_flaky=0 toolkey=fixture\n", log) >= 0;
    return fclose(log) == 0 && ok;
}

static int parent_vmmr_selector(const char *root)
{
    const char all[] = "--exact=test_hex_codec,test_varint_codec,test_bech32m,test_dev_proof_rootless_cache";
    char store[PATH_MAX], log[PATH_MAX], selector[sizeof(all)], why[128];
    struct zcl_dev_rootless_vmmr_run run = {0};
    struct zcl_dev_acceptance_receipt_v1 receipt = {.source_cas_root = {4}};
    struct zcl_dev_proof_dimension dim = {.selected = 4, .ran = 4};
    const uint8_t helpers[32] = {9};
    unsigned failures = 0;
    snprintf(store, sizeof(store), "%s/selector", root);
    snprintf(log, sizeof(log), "%s/cold.log", root);
    TEST("parent narrows the runner selector and restores complete signed-receipt accounting") {
        ASSERT(setenv(ZCL_DEV_VMMR_ENV, store, 1) == 0 && fixture_log(log));
        ASSERT(unsetenv(ZCL_DEV_VMMR_SKIP_ENV) == 0);
        memcpy(selector, all, sizeof(all));
        zcl_dev_rootless_vmmr_prepare(&run, "source", &receipt, helpers, selector, &dim, NULL);
        ASSERT(dim.selected == 4 && !strcmp(selector, all));
        ASSERT(zcl_dev_rootless_vmmr_account(&run, &dim, log, why, sizeof(why)));
        zcl_dev_rootless_vmmr_finish(&run, true, NULL);
        run = (struct zcl_dev_rootless_vmmr_run){0};

        ASSERT(setenv(ZCL_DEV_VMMR_SKIP_ENV, "1", 1) == 0);
        zcl_dev_rootless_vmmr_prepare(&run, "source", &receipt, helpers, selector, &dim, NULL);
        ASSERT(dim.selected == 2 && run.reused == 2);
        ASSERT(strstr(selector, "test_dev_proof_rootless_cache") != NULL);
        ASSERT(!zcl_dev_rootless_vmmr_account(&run, &dim, log, why, sizeof(why)));
        dim.ran = dim.selected;
        ASSERT(zcl_dev_rootless_vmmr_account(&run, &dim, log, why, sizeof(why)));
        ASSERT(dim.selected == 4 && dim.ran == 2 && dim.reused == 2);
        PASS();
    }
_test_next:;
    zcl_dev_rootless_vmmr_finish(&run, false, NULL);
    return (int)failures;
}

static void prepare_fixture(struct zcl_dev_rootless_vmmr_run *run, const char *source,
    const struct zcl_dev_acceptance_receipt_v1 *receipt, const uint8_t helpers[32])
{
    char selector[] = "--exact=test_hex_codec,test_varint_codec,test_bech32m,test_make_lint_gates_realroot";
    struct zcl_dev_proof_dimension dim = {.selected = 4};
    zcl_dev_rootless_vmmr_prepare(run, source, receipt, helpers, selector, &dim, NULL);
}

static bool fixture_runs_cold(const char *source,
    const struct zcl_dev_acceptance_receipt_v1 *receipt, const uint8_t helpers[32])
{
    struct zcl_dev_rootless_vmmr_run run = {0};
    prepare_fixture(&run, source, receipt, helpers);
    bool cold = run.count == 4 && run.reused == 0 && run.groups[3].cold_only;
    zcl_dev_rootless_vmmr_finish(&run, false, NULL);
    return cold;
}

static int parent_vmmr_invalidation(const char *root)
{
    char store[PATH_MAX];
    struct zcl_dev_rootless_vmmr_run run = {0};
    struct zcl_dev_acceptance_receipt_v1 receipt = {.source_cas_root = {4}};
    const uint8_t helpers[32] = {9}, changed_runner[32] = {8};
    unsigned failures = 0;
    snprintf(store, sizeof(store), "%s/invalidation", root);
    TEST("monolithic runner keeps snapshot, runner, build and policy changes cold") {
        ASSERT(setenv(ZCL_DEV_VMMR_ENV, store, 1) == 0);
        ASSERT(setenv(ZCL_DEV_VMMR_SKIP_ENV, "1", 1) == 0);
        prepare_fixture(&run, "source", &receipt, helpers);
        ASSERT(run.count == 4 && run.groups[3].cold_only);
        ASSERT(!memcmp(run.groups[3].key, (const uint8_t[32]){0}, 32));
        ASSERT(zcl_dev_rootless_vmmr_issue_parent_leaves(run.groups, run.count,
            true, true, &run.head, NULL, 0));
        ASSERT(run.head.leaf_count == 3);
        ASSERT(fixture_runs_cold("sourcd", &receipt, helpers));
        ASSERT(fixture_runs_cold("source", &receipt, changed_runner));
        uint8_t *const roots[] = {receipt.source_cas_root, receipt.compiler_root,
            receipt.flags_root, receipt.environment_root, receipt.build_graph_root,
            receipt.impact_policy_root};
        for (size_t i = 0; i < sizeof(roots) / sizeof(roots[0]); ++i) {
            roots[i][0] ^= 1u;
            ASSERT(fixture_runs_cold("source", &receipt, helpers));
            roots[i][0] ^= 1u;
        }
        PASS();
    }
_test_next:;
    zcl_dev_rootless_vmmr_finish(&run, false, NULL);
    return (int)failures;
}

static int parent_vmmr_audit_stride(const char *root)
{
    enum { count = 33 };
    struct zcl_dev_rootless_vmmr_group groups[count] = {0};
    struct zcl_dev_rootless_vmmr_pin head;
    bool skipped[count];
    char store[PATH_MAX];
    unsigned failures = 0;
    snprintf(store, sizeof(store), "%s/audit", root);
    for (unsigned i = 0; i < count; ++i) {
        snprintf(groups[i].name, sizeof(groups[i].name), "test_audit_%u", i);
        groups[i].key[0] = (uint8_t)(i + 1u);
    }
    TEST("cold audit samples once per 32 matches and from the final partial block") {
        ASSERT(setenv(ZCL_DEV_VMMR_ENV, store, 1) == 0);
        ASSERT(setenv(ZCL_DEV_VMMR_SKIP_ENV, "1", 1) == 0);
        ASSERT(zcl_dev_rootless_vmmr_issue_parent_leaves(groups, count, true, true, &head, NULL, 0));
        ASSERT(zcl_dev_rootless_vmmr_select_skips("source", groups, count, &head, NULL, 0) == count - 2);
        ASSERT(!groups[count - 1].skipped);
        for (size_t i = 0; i < count; ++i) skipped[i] = groups[i].skipped;
        ASSERT(zcl_dev_rootless_vmmr_select_skips("source", groups, count, &head, NULL, 0) == count - 2);
        for (size_t i = 0; i < count; ++i) ASSERT(groups[i].skipped == skipped[i]);
        PASS();
    }
_test_next:;
    return (int)failures;
}

static int parent_vmmr_roundtrip(const char *root)
{
    char why[128] = {0};
    struct zcl_dev_rootless_vmmr_group groups[] = {
        {.name = "test_first", .key = {1}},
        {.name = "test_second", .key = {2}},
        {.name = "test_third", .key = {3}},
    };
    struct zcl_dev_rootless_vmmr_pin head = {0}, next = {0};
    const size_t count = sizeof(groups) / sizeof(groups[0]);
    unsigned failures = 0;
    TEST("accepted confined PASS advances the parent pin and admits only exact unsampled keys") {
        ASSERT(setenv(ZCL_DEV_VMMR_ENV, root, 1) == 0);
        ASSERT(setenv("ZCL_DEV_PROOF_ROOTLESS", "1", 1) == 0);
        ASSERT(unsetenv(ZCL_DEV_VMMR_SKIP_ENV) == 0);
        ASSERT(!zcl_dev_rootless_vmmr_issue_parent_leaves(groups, count, false, true, &head, why, sizeof(why)));
        ASSERT(!zcl_dev_rootless_vmmr_issue_parent_leaves(groups, count, true, false, &head, why, sizeof(why)));
        ASSERT(zcl_dev_rootless_vmmr_issue_parent_leaves(groups, count, true, true, &head, why, sizeof(why)));
        ASSERT(head.leaf_count == count);
        ASSERT(zcl_dev_rootless_vmmr_select_skips("source", groups, count, &next, why, sizeof(why)) == 0);
        ASSERT(setenv(ZCL_DEV_VMMR_SKIP_ENV, "1", 1) == 0);
        ASSERT(zcl_dev_rootless_vmmr_select_skips("source", groups, count, &next, why, sizeof(why)) == count - 1);
        ASSERT(next.leaf_count == head.leaf_count && !memcmp(head.root, next.root, sizeof(head.root)));
        bool first[3];
        for (size_t i = 0; i < count; ++i) first[i] = groups[i].skipped;
        ASSERT(zcl_dev_rootless_vmmr_select_skips("source", groups, count, &next, why, sizeof(why)) == count - 1);
        for (size_t i = 0; i < count; ++i) ASSERT(first[i] == groups[i].skipped);
        ASSERT(zcl_dev_rootless_vmmr_issue_parent_leaves(groups, count, true, true, &next, why, sizeof(why)));
        ASSERT(next.leaf_count == head.leaf_count + 1 && memcmp(head.root, next.root, sizeof(head.root)));
        size_t edited = groups[0].skipped ? 0u : 1u;
        groups[edited].key[31] ^= 1u;
        ASSERT(zcl_dev_rootless_vmmr_select_skips("source", groups, count, &head, why, sizeof(why)) == count - 2);
        ASSERT(!groups[edited].skipped);
        ASSERT(unsetenv("ZCL_DEV_PROOF_ROOTLESS") == 0);
        ASSERT(zcl_dev_rootless_vmmr_select_skips("source", groups, count, &head, why, sizeof(why)) == 0);
        ASSERT(setenv("ZCL_DEV_PROOF_ROOTLESS", "1", 1) == 0);
        ASSERT(!groups[0].skipped && !groups[1].skipped && !groups[2].skipped);
        PASS();
    }
_test_next:;
    return (int)failures;
}

static bool subsystem_write(const char *path, const char *bytes)
{
    FILE *file = fopen(path, "wb");
    if (!file) return false;
    bool ok = fputs(bytes, file) >= 0;
    return fclose(file) == 0 && ok;
}

static int subsystem_vmmr(const char *root)
{
    static const char *const paths[] = {"test_sub_fixture", "sub/a.o", "sub/a.d", "sub/b.o", "sub/b.d"};
    static const char manifest[] = "sub/a.o\nsub/b.o\n";
    static const char manifest_path[] = "test_sub_fixture.inputs.txt";
    char files[sizeof(paths) / sizeof(paths[0])][PATH_MAX];
    char inputs[PATH_MAX], store[PATH_MAX], directory[PATH_MAX], link[PATH_MAX], why[128];
    uint8_t build[32] = {1, 2}, policy[32] = {3, 4}, closure[32], changed[32];
    struct zcl_dev_rootless_vmmr_group groups[32] = {0};
    struct zcl_dev_rootless_vmmr_pin head, verified;
    unsigned failures = 0;
    snprintf(inputs, sizeof(inputs), "%s/%s", root, manifest_path);
    snprintf(store, sizeof(store), "%s/subsystem-verdicts", root);
    snprintf(directory, sizeof(directory), "%s/sub", root);
    for (size_t i = 0; i < sizeof(paths) / sizeof(paths[0]); ++i)
        snprintf(files[i], sizeof(files[i]), "%s/%s", root, paths[i]);
    for (size_t i = 0; i < sizeof(groups) / sizeof(groups[0]); ++i)
        snprintf(groups[i].name, sizeof(groups[i].name), "test_sub_%zu", i);
    TEST("subsystem closure admits signed PASS with one in 32 cold and misses on changed inputs") {
        ASSERT(mkdir(directory, 0700) == 0);
        for (size_t i = 0; i < sizeof(paths) / sizeof(paths[0]); ++i)
            ASSERT(subsystem_write(files[i], paths[i]));
        ASSERT(subsystem_write(inputs, manifest));
        ASSERT(zcl_dev_vmmr_subsystem_closure(root, paths[0], manifest_path,
            build, policy, closure, why, sizeof(why)));
        ASSERT(zcl_dev_vmmr_subsystem_closure(root, paths[0], manifest_path,
            build, policy, changed, why, sizeof(why)));
        ASSERT(!memcmp(closure, changed, 32) && !why[0]);
        ASSERT(setenv(ZCL_DEV_VMMR_ENV, store, 1) == 0);
        ASSERT(setenv(ZCL_DEV_VMMR_SKIP_ENV, "1", 1) == 0);
        ASSERT(zcl_dev_vmmr_subsystem_can_skip("source", "fixture", closure, policy,
            groups, 32, &head, why, sizeof(why)) == 0);
        ASSERT(zcl_dev_rootless_vmmr_issue_parent_leaves(groups, 32, true, true,
            &head, why, sizeof(why)));
        ASSERT(head.leaf_count == 32);
        ASSERT(zcl_dev_vmmr_subsystem_can_skip("source", "fixture", closure, policy,
            groups, 32, &verified, why, sizeof(why)) == 31);
        ASSERT(verified.leaf_count == head.leaf_count && !memcmp(head.root, verified.root, 32));
        size_t skipped = 0;
        for (size_t i = 0; i < 32; ++i) skipped += groups[i].skipped;
        ASSERT(skipped == 31);
        ASSERT(zcl_dev_vmmr_subsystem_can_skip("source", "other", closure, policy,
            groups, 32, &verified, why, sizeof(why)) == 0);
        for (size_t i = 0; i < sizeof(paths) / sizeof(paths[0]); ++i) {
            ASSERT(flip_byte(files[i], 0));
            ASSERT(zcl_dev_vmmr_subsystem_closure(root, paths[0], manifest_path,
                build, policy, changed, why, sizeof(why)));
            ASSERT(memcmp(closure, changed, 32));
            ASSERT(zcl_dev_vmmr_subsystem_can_skip("source", "fixture", changed, policy,
                groups, 32, &verified, why, sizeof(why)) == 0);
            ASSERT(flip_byte(files[i], 0));
        }
        uint8_t *const ids[] = {build, policy};
        for (size_t i = 0; i < sizeof(ids) / sizeof(ids[0]); ++i) {
            ids[i][0] ^= 1u;
            ASSERT(zcl_dev_vmmr_subsystem_closure(root, paths[0], manifest_path,
                build, policy, changed, why, sizeof(why)));
            ASSERT(memcmp(closure, changed, 32));
            ASSERT(zcl_dev_vmmr_subsystem_can_skip("source", "fixture", changed, policy,
                groups, 32, &verified, why, sizeof(why)) == 0);
            ids[i][0] ^= 1u;
        }
        PASS();
    }
    TEST("subsystem closure refuses invalid manifests, unsafe paths and unpinned inputs") {
        static const struct { const char *bytes; const char *reason; } bad[] = {
            {"sub/b.o\nsub/a.o\n", "subsystem_manifest_unsorted"},
            {"sub/a.o\nsub/a.o\n", "subsystem_manifest_duplicate"},
            {"sub/../sub/a.o\n", "subsystem_manifest_path"},
            {"/sub/a.o\n", "subsystem_manifest_path"},
            {"sub/a.d\n", "subsystem_manifest_path"},
            {"", "subsystem_manifest_empty"},
        };
        for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); ++i) {
            ASSERT(subsystem_write(inputs, bad[i].bytes));
            ASSERT(!zcl_dev_vmmr_subsystem_closure(root, paths[0], manifest_path,
                build, policy, changed, why, sizeof(why)));
            ASSERT_STR_EQ(why, bad[i].reason);
        }
        ASSERT(subsystem_write(inputs, manifest));
        ASSERT(unlink(files[2]) == 0);
        ASSERT(!zcl_dev_vmmr_subsystem_closure(root, paths[0], manifest_path,
            build, policy, changed, why, sizeof(why)));
        ASSERT_STR_EQ(why, "subsystem_depfile");
        ASSERT(subsystem_write(files[2], paths[2]));
        ASSERT(unlink(files[1]) == 0 && symlink("b.o", files[1]) == 0);
        ASSERT(!zcl_dev_vmmr_subsystem_closure(root, paths[0], manifest_path,
            build, policy, changed, why, sizeof(why)));
        ASSERT_STR_EQ(why, "subsystem_object_file");
        ASSERT(unlink(files[1]) == 0 && subsystem_write(files[1], paths[1]));
        ASSERT(unlink(files[0]) == 0 && symlink("sub/a.o", files[0]) == 0);
        ASSERT(!zcl_dev_vmmr_subsystem_closure(root, paths[0], manifest_path,
            build, policy, changed, why, sizeof(why)));
        ASSERT_STR_EQ(why, "subsystem_binary_file");
        ASSERT(unlink(files[0]) == 0 && subsystem_write(files[0], paths[0]));
        snprintf(link, sizeof(link), "%s/link", root);
        ASSERT(symlink("sub", link) == 0 && subsystem_write(inputs, "link/a.o\n"));
        ASSERT(!zcl_dev_vmmr_subsystem_closure(root, paths[0], manifest_path,
            build, policy, changed, why, sizeof(why)));
        ASSERT_STR_EQ(why, "subsystem_object_file");
        ASSERT(!zcl_dev_vmmr_subsystem_closure(link, paths[0], manifest_path,
            build, policy, changed, why, sizeof(why)));
        ASSERT_STR_EQ(why, "subsystem_root_directory");
        ASSERT(!zcl_dev_vmmr_subsystem_closure(root, paths[0], manifest_path,
            (const uint8_t[32]){0}, policy, changed, why, sizeof(why)));
        ASSERT_STR_EQ(why, "subsystem_build_system_id");
        ASSERT(!zcl_dev_vmmr_subsystem_closure(root, paths[0], manifest_path,
            build, (const uint8_t[32]){0}, changed, why, sizeof(why)));
        ASSERT_STR_EQ(why, "subsystem_impact_policy_root");
        PASS();
    }
_test_next:;
    return (int)failures;
}
#endif

int test_dev_proof_rootless_vmmr_skip(void);
int test_dev_proof_rootless_vmmr_skip(void)
{
#if !defined(_WIN32)
    char root[PATH_MAX - 150] = {0};
    test_make_tmpdir(root, sizeof(root), "rootless_vmmr_skip", "roundtrip");
    if (!root[0] || setenv("XDG_STATE_HOME", root, 1) != 0) return 1;
    char canonical[PATH_MAX];
    int result = realpath(root, canonical) ? parent_vmmr_roundtrip(canonical) : 1;
    if (!result) result = parent_vmmr_tamper(canonical);
    if (!result) result = parent_vmmr_selector(canonical);
    if (!result) result = parent_vmmr_invalidation(canonical);
    if (!result) result = parent_vmmr_audit_stride(canonical);
    if (!result) result = subsystem_vmmr(canonical);
    (void)unsetenv("XDG_STATE_HOME");
    (void)unsetenv("ZCL_DEV_PROOF_ROOTLESS");
    (void)unsetenv(ZCL_DEV_VMMR_ENV);
    (void)unsetenv(ZCL_DEV_VMMR_SKIP_ENV);
    (void)test_rm_rf_recursive(root);
    return result;
#else
    return 0;
#endif
}
