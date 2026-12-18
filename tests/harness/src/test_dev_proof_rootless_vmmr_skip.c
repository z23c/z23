/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#if !defined(_WIN32) && !defined(_DEFAULT_SOURCE)
#define _DEFAULT_SOURCE
#endif
#include "test/test_core.h"
#include "dev_proof_rootless_vmmr_skip.h"
#include "base/hex.h"
#include "json/json.h"
#include <stdlib.h>

#if !defined(_WIN32)
#include "platform/time_compat.h"
#include <errno.h>
#include <fcntl.h>
#include <sys/wait.h>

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

static bool tamper_leaf(const char *dir, size_t index)
{
    struct zcl_dev_vmmr_chain chain;
    if (!zcl_dev_vmmr_load(dir, &chain, NULL, 0)) return false;
    char hex[65], object[PATH_MAX];
    bool ok = index < chain.leaf_count;
    if (ok) {
        zcl_hex_encode(chain.roots + index * 32u, 32, hex);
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
        ASSERT(tamper_leaf(path, 0));
        ASSERT(zcl_dev_rootless_vmmr_select_skips("source", groups, 2, &head, why, sizeof(why)) == 0);
        ASSERT(!strcmp(why, "verdict_parent_leaf_invalid"));
        PASS();
    }
_test_next:;
    return (int)failures;
}

static bool append_pinned_leaf(const char *dir, const uint8_t leaf[32])
{
    struct zcl_dev_vmmr_chain chain = {0};
    if (!zcl_dev_vmmr_append(dir, (const uint8_t (*)[32])leaf, 1,
                             platform_time_wall_unix(), &chain, NULL, 0))
        return false;
    struct zcl_dev_rootless_vmmr_pin pin = {.leaf_count = chain.leaf_count};
    memcpy(pin.root, chain.head_root, 32);
    zcl_dev_vmmr_release(&chain);
    return zcl_dev_rootless_vmmr_pin_write(dir, &pin, NULL, 0);
}

static int parent_vmmr_conflict(const char *root)
{
    char store[PATH_MAX], dir[PATH_MAX], objects[PATH_MAX], log[PATH_MAX], foreign[PATH_MAX];
    snprintf(store, sizeof(store), "%s/conflict", root);
    snprintf(dir, sizeof(dir), "%s/conflict/%s", root, ZCL_DEV_VMMR_PARENT_DIR);
    snprintf(objects, sizeof(objects), "%s/conflict/%s/objects", root, ZCL_DEV_VMMR_PARENT_DIR);
    snprintf(log, sizeof(log), "%s/conflict/%s/chain.log", root, ZCL_DEV_VMMR_PARENT_DIR);
    snprintf(foreign, sizeof(foreign), "%s/foreign", root);
    struct zcl_dev_rootless_vmmr_group groups[] = {
        {.name = "subsystem_runner_v1", .key = {1}},
        {.name = "subsystem_runner_v1", .key = {1, [31] = 1}},
        {.name = "other_group", .key = {1}},
    };
    struct zcl_dev_rootless_vmmr_pin head;
    uint8_t leaf[32];
    char why[128];
    unsigned failures = 0;
    TEST("signed FAIL then PASS excludes only the exact group and full key before sampling") {
        ASSERT(setenv(ZCL_DEV_VMMR_ENV, store, 1) == 0);
        ASSERT(zcl_dev_rootless_vmmr_issue_parent_leaves(groups + 1, 1, true, true,
                                                        &head, why, sizeof(why)));
        ASSERT(zcl_dev_observation_record(objects, groups[0].key, groups[0].name,
                                          ZCL_DEV_VERDICT_LEAF_FAIL, 1, leaf, NULL, 0));
        ASSERT(append_pinned_leaf(dir, leaf));
        /* Issuance replays the pinned history without requesting any skips. */
        ASSERT(zcl_dev_rootless_vmmr_issue_parent_leaves(groups, 3, true, true,
                                                        &head, why, sizeof(why)));
        ASSERT(head.leaf_count == 5);
        ASSERT(zcl_dev_rootless_vmmr_select_skips("source", groups, 3, &head, why, sizeof(why)) == 1);
        ASSERT(head.leaf_count == 5 && !groups[0].skipped);
        ASSERT(groups[1].skipped != groups[2].skipped);
        PASS();
    }
    TEST("a damaged trailing PASS after conflict refuses both selection and issuance") {
        ASSERT(tamper_leaf(dir, 4));
        ASSERT(zcl_dev_rootless_vmmr_select_skips("source", groups, 3, &head, why, sizeof(why)) == 0);
        ASSERT_STR_EQ(why, "verdict_parent_leaf_invalid");
        ASSERT(!head.leaf_count && !groups[0].skipped && !groups[1].skipped && !groups[2].skipped);
        ASSERT(!zcl_dev_rootless_vmmr_issue_parent_leaves(groups, 3, true, true,
                                                         &head, why, sizeof(why)));
        ASSERT_STR_EQ(why, "verdict_parent_leaf_invalid");
        ASSERT(tamper_leaf(dir, 4));
        PASS();
    }
    TEST("a locally pinned foreign PASS and rollback to an older valid chain both refuse reuse") {
        struct stat prior;
        ASSERT(stat(log, &prior) == 0);
        ASSERT(mkdir(foreign, 0700) == 0 && setenv("XDG_STATE_HOME", foreign, 1) == 0);
        ASSERT(zcl_dev_observation_record(objects, groups[2].key, groups[2].name,
                                          ZCL_DEV_VERDICT_LEAF_PASS, 2, leaf, NULL, 0));
        ASSERT(setenv("XDG_STATE_HOME", root, 1) == 0);
        ASSERT(append_pinned_leaf(dir, leaf));
        ASSERT(zcl_dev_rootless_vmmr_select_skips("source", groups, 3, &head, why, sizeof(why)) == 0);
        ASSERT_STR_EQ(why, "verdict_parent_leaf_invalid");
        ASSERT(!head.leaf_count && !groups[0].skipped && !groups[1].skipped && !groups[2].skipped);
        ASSERT(truncate(log, prior.st_size) == 0);
        ASSERT(zcl_dev_rootless_vmmr_select_skips("source", groups, 3, &head, why, sizeof(why)) == 0);
        ASSERT_STR_EQ(why, "verdict_pin_chain_mismatch");
        ASSERT(!head.leaf_count && !groups[0].skipped && !groups[1].skipped && !groups[2].skipped);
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

static int subsystem_runtime_input(const char *root)
{
    static const char manifest_path[] = "test_sub_fixture.inputs.txt";
    static const char plain[] = "sub/a.o\nsub/b.o\n";
    static const char bound[] = "fix.bin\nsub/a.o\nsub/b.o\n";
    char inputs[PATH_MAX], bin[PATH_MAX], why[128];
    uint8_t build[32] = {1, 2}, policy[32] = {3, 4};
    uint8_t objects_only[32], with_bin[32], flipped[32];
    unsigned failures = 0;
    snprintf(inputs, sizeof(inputs), "%s/%s", root, manifest_path);
    snprintf(bin, sizeof(bin), "%s/fix.bin", root);
    TEST("subsystem closure hashes a non-object runtime input") {
        ASSERT(subsystem_write(inputs, plain));
        ASSERT(zcl_dev_vmmr_subsystem_closure(root, "test_sub_fixture", manifest_path,
            build, policy, objects_only, why, sizeof(why)));
        ASSERT(!why[0]);
        ASSERT(subsystem_write(bin, "image-v1"));
        ASSERT(subsystem_write(inputs, bound));
        ASSERT(zcl_dev_vmmr_subsystem_closure(root, "test_sub_fixture", manifest_path,
            build, policy, with_bin, why, sizeof(why)));
        ASSERT(!why[0]);
        ASSERT(memcmp(objects_only, with_bin, 32));
        ASSERT(flip_byte(bin, 0));
        ASSERT(zcl_dev_vmmr_subsystem_closure(root, "test_sub_fixture", manifest_path,
            build, policy, flipped, why, sizeof(why)));
        ASSERT(!why[0]);
        ASSERT(memcmp(with_bin, flipped, 32));
        ASSERT(unlink(bin) == 0);
        ASSERT(!zcl_dev_vmmr_subsystem_closure(root, "test_sub_fixture", manifest_path,
            build, policy, flipped, why, sizeof(why)));
        ASSERT_STR_EQ(why, "subsystem_object_file");
        ASSERT(subsystem_write(inputs, plain));
        PASS();
    }
_test_next:;
    return (int)failures;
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
    failures += (unsigned)subsystem_runtime_input(root);
_test_next:;
    return (int)failures;
}
#if !defined(__APPLE__)
/* Exercise the standalone entry point with real argv and captured stdout. */
int zcl_sub_vmmr_cli_run(int argc, char **argv);

/* The forked CLI child must have been reaped and exited with `expected`. */
static bool subsystem_child_exited(pid_t child, pid_t waited, int status, int expected)
{
    return child > 0 && waited == child && WIFEXITED(status) &&
           WEXITSTATUS(status) == expected;
}

/* Capture one CLI invocation's stdout. True only when the child exits with
 * `expected` and the whole capture is one NUL-free byte range; `*captured`
 * reports its exact length, so callers must assert got == 0 for empty stdout
 * and got == strlen(line) when parsing a verdict, keeping an embedded NUL
 * from posing as empty or shortened output. */
static bool subsystem_cli_call(char *argv[], int argc, int expected, char line[256],
                               size_t *captured)
{
    FILE *output = tmpfile();
    if (!output) return false;
    (void)fflush(NULL);
    pid_t child = fork();
    if (child == 0) {
        if (dup2(fileno(output), STDOUT_FILENO) < 0) _exit(127);
        _exit(zcl_sub_vmmr_cli_run(argc, argv));
    }
    int status = 0;
    pid_t waited;
    do {
        waited = child < 0 ? -1 : waitpid(child, &status, 0);
    } while (child >= 0 && waited < 0 && errno == EINTR);
    rewind(output);
    size_t got = fread(line, 1, 255, output);
    line[got] = 0;
    bool ok = !ferror(output) && feof(output) && !memchr(line, '\0', got) &&
              subsystem_child_exited(child, waited, status, expected);
    if (captured) *captured = got;
    return fclose(output) == 0 && ok;
}

static bool subsystem_cli_verdict(const char *line, size_t got, const char *outcome,
                                  int exit_code, const char *closure)
{
    char expected[112];
    if (got != strlen(line)) return false;
    snprintf(expected, sizeof(expected), "SUBSYSTEM VMMR VERDICT sub=fixture outcome=%s child_exit=%d elapsed_us=",
             outcome, exit_code);
    if (strncmp(line, expected, strlen(expected))) return false;
    const char *elapsed = line + strlen(expected);
    size_t digits = strspn(elapsed, "0123456789");
    snprintf(expected, sizeof(expected), " inputs_hashed=3 closure=%s\n", closure);
    return digits && !strcmp(elapsed + digits, expected);
}

/* The --json line must parse as exactly one zcl.sub_vmmr_verdict.v1 object
 * with typed fields and the observed values. */
static bool json_field_str(const struct json_value *doc, const char *key, const char *want)
{
    const struct json_value *field = json_get(doc, key);
    return field && field->type == JSON_STR && !strcmp(field->val.s, want);
}

static bool json_field_int(const struct json_value *doc, const char *key, int64_t want)
{
    const struct json_value *field = json_get(doc, key);
    return field && field->type == JSON_INT && field->val.i == want;
}

static bool json_field_int_min(const struct json_value *doc, const char *key, int64_t floor)
{
    const struct json_value *field = json_get(doc, key);
    return field && field->type == JSON_INT && field->val.i >= floor;
}

static bool subsystem_cli_json_verdict(const char *line, size_t got, const char *outcome,
                                       int child_exit, const char *closure)
{
    struct json_value doc = {0};
    size_t len = strlen(line);
    bool one_line = len > 1 && line[len - 1] == '\n' && !memchr(line, '\n', len - 1);
    bool ok = got == len && one_line && json_read(&doc, line, len) && doc.type == JSON_OBJ &&
        doc.num_children == 7 &&
        json_field_str(&doc, "schema", "zcl.sub_vmmr_verdict.v1") &&
        json_field_str(&doc, "sub", "fixture") &&
        json_field_str(&doc, "outcome", outcome) &&
        json_field_str(&doc, "closure", closure) &&
        json_field_int(&doc, "child_exit", child_exit) &&
        json_field_int(&doc, "inputs_hashed", 3) &&
        json_field_int_min(&doc, "elapsed_us", 0);
    json_free(&doc);
    return ok;
}

static int subsystem_cli_json(const char *root, const char *build_hex, const char *policy_hex,
                              const char *closure_hex, const char *nonce)
{
    char store[PATH_MAX], line[256];
    size_t got = 0;
    unsigned failures = 0;
    snprintf(store, sizeof(store), "%s/cli-json-store", root);
    char *argv[] = {"sub-vmmr-run", "--store", store, "--root", (char *)root,
        "--sub", "fixture", "--bin", "test_sub_fixture",
        "--manifest", "test_sub_fixture.inputs.txt", "--build-id", (char *)build_hex,
        "--policy-id", (char *)policy_hex, "--nonce", (char *)nonce, "--json", NULL};
    const int argc = (int)(sizeof(argv) / sizeof(argv[0])) - 1;
    TEST("subsystem CLI --json emits one typed verdict object for cold and warm runs") {
        ASSERT(subsystem_cli_call(argv, argc, 0, line, &got));
        ASSERT(subsystem_cli_json_verdict(line, got, "SUB_RAN_PASSED_RECORDED", 0, closure_hex));
        ASSERT(subsystem_cli_call(argv, argc, 0, line, &got));
        ASSERT(subsystem_cli_json_verdict(line, got, "SUB_SKIPPED_VERIFIED", -1, closure_hex));
        PASS();
    }
_test_next:;
    return (int)failures;
}

/* Every malformed invocation must fail closed: exit 2, nothing on stdout. */
static int subsystem_cli_fail_closed(const char *root, const char *build_hex,
                                     const char *policy_hex)
{
    char store[PATH_MAX], line[256], hex63[65], non_hex[65];
    size_t got = 0;
    unsigned failures = 0;
    snprintf(store, sizeof(store), "%s/cli-refuse-store", root);
    snprintf(hex63, sizeof(hex63), "%.63s", build_hex);
    snprintf(non_hex, sizeof(non_hex), "zz%.62s", build_hex);
    char *base[] = {"sub-vmmr-run", "--store", store, "--root", (char *)root,
        "--sub", "fixture", "--bin", "test_sub_fixture",
        "--manifest", "test_sub_fixture.inputs.txt", "--build-id", (char *)build_hex,
        "--policy-id", (char *)policy_hex, NULL};
    const int argc = (int)(sizeof(base) / sizeof(base[0])) - 1;
    char *argv[24];
    TEST("subsystem CLI refuses bad invocations with exit 2 and an empty stdout") {
        memcpy(argv, base, sizeof(base));
        argv[11] = "--policy-id";            /* drop --build-id and its value */
        argv[12] = (char *)policy_hex;
        ASSERT(subsystem_cli_call(argv, argc - 2, 2, line, &got) && got == 0);
        memcpy(argv, base, sizeof(base));
        argv[argc] = "--sub";                /* duplicate --sub */
        argv[argc + 1] = "fixture";
        ASSERT(subsystem_cli_call(argv, argc + 2, 2, line, &got) && got == 0);
        memcpy(argv, base, sizeof(base));
        argv[argc] = "--json";               /* duplicate --json */
        argv[argc + 1] = "--json";
        ASSERT(subsystem_cli_call(argv, argc + 2, 2, line, &got) && got == 0);
        memcpy(argv, base, sizeof(base));
        argv[argc] = "--force-cold";         /* duplicate --force-cold */
        argv[argc + 1] = "--force-cold";
        ASSERT(subsystem_cli_call(argv, argc + 2, 2, line, &got) && got == 0);
        memcpy(argv, base, sizeof(base));
        argv[argc] = "--bogus";              /* unknown flag */
        ASSERT(subsystem_cli_call(argv, argc + 1, 2, line, &got) && got == 0);
        memcpy(argv, base, sizeof(base));
        argv[12] = hex63;                    /* 63-hex --build-id */
        ASSERT(subsystem_cli_call(argv, argc, 2, line, &got) && got == 0);
        memcpy(argv, base, sizeof(base));
        argv[12] = non_hex;                  /* non-hex --build-id */
        ASSERT(subsystem_cli_call(argv, argc, 2, line, &got) && got == 0);
        memcpy(argv, base, sizeof(base));
        argv[14] = hex63;                    /* 63-hex --policy-id */
        ASSERT(subsystem_cli_call(argv, argc, 2, line, &got) && got == 0);
        memcpy(argv, base, sizeof(base));
        argv[14] = non_hex;                  /* non-hex --policy-id */
        ASSERT(subsystem_cli_call(argv, argc, 2, line, &got) && got == 0);
        memcpy(argv, base, sizeof(base));
        argv[6] = "fix/ture";                /* --sub containing '/' */
        ASSERT(subsystem_cli_call(argv, argc, 2, line, &got) && got == 0);
        memcpy(argv, base, sizeof(base));
        argv[6] = "fix\"ture";               /* --sub containing a quote */
        ASSERT(subsystem_cli_call(argv, argc, 2, line, &got) && got == 0);
        PASS();
    }
_test_next:;
    return (int)failures;
}

/* A failing child exits 1 in both formats and records no warm-skip receipt:
 * every follow-up invocation, JSON included, re-runs the child instead of
 * skipping. */
static int subsystem_cli_failure(const char *root, const char *build_hex, const char *policy_hex,
                                 const char *closure_hex, const char *nonce)
{
    char store[PATH_MAX], control[PATH_MAX], line[256];
    size_t got = 0;
    unsigned failures = 0;
    snprintf(store, sizeof(store), "%s/cli-fail-store", root);
    snprintf(control, sizeof(control), "%s/control", root);
    char *argv[] = {"sub-vmmr-run", "--store", store, "--root", (char *)root,
        "--sub", "fixture", "--bin", "test_sub_fixture",
        "--manifest", "test_sub_fixture.inputs.txt", "--build-id", (char *)build_hex,
        "--policy-id", (char *)policy_hex, "--nonce", (char *)nonce, "--json", NULL};
    const int argc = (int)(sizeof(argv) / sizeof(argv[0])) - 2;
    TEST("subsystem CLI reports a failing child as exit 1 in both formats") {
        ASSERT(subsystem_write(control, "f"));
        ASSERT(subsystem_cli_call(argv, argc, 1, line, &got));
        ASSERT(subsystem_cli_verdict(line, got, "SUB_RAN_FAILED", 1, closure_hex));
        ASSERT(subsystem_cli_call(argv, argc, 1, line, &got));
        ASSERT(subsystem_cli_verdict(line, got, "SUB_RAN_FAILED", 1, closure_hex));
        ASSERT(subsystem_cli_call(argv, argc + 1, 1, line, &got));
        ASSERT(subsystem_cli_json_verdict(line, got, "SUB_RAN_FAILED", 1, closure_hex));
        ASSERT(subsystem_cli_call(argv, argc + 1, 1, line, &got));
        ASSERT(subsystem_cli_json_verdict(line, got, "SUB_RAN_FAILED", 1, closure_hex));
        ASSERT(unlink(control) == 0);
        PASS();
    }
_test_next:;
    return (int)failures;
}

static int subsystem_cli(const char *root, const uint8_t build[32], const uint8_t policy[32],
                          const uint8_t closure[32], uint64_t warm, uint64_t audit)
{
    char store[PATH_MAX], line[256], build_hex[65], policy_hex[65], closure_hex[65], nonce[21];
    size_t got = 0;
    snprintf(store, sizeof(store), "%s/cli-store", root);
    zcl_hex_encode(build, 32, build_hex);
    zcl_hex_encode(policy, 32, policy_hex);
    zcl_hex_encode(closure, 32, closure_hex);
    snprintf(nonce, sizeof(nonce), "%" PRIu64, warm);
    char *argv[] = {"sub-vmmr-run", "--store", store, "--root", (char *)root,
        "--sub", "fixture", "--bin", "test_sub_fixture",
        "--manifest", "test_sub_fixture.inputs.txt", "--build-id", build_hex,
        "--policy-id", policy_hex, "--nonce", nonce, "--force-cold", NULL};
    const int argc = (int)(sizeof(argv) / sizeof(argv[0])) - 2;
    unsigned failures = 0;
    TEST("subsystem CLI emits exactly one verdict for cold, warm, audit and forced runs") {
        ASSERT(subsystem_cli_call(argv, argc, 0, line, &got));
        ASSERT(subsystem_cli_verdict(line, got, "SUB_RAN_PASSED_RECORDED", 0, closure_hex));
        ASSERT(subsystem_cli_call(argv, argc, 0, line, &got));
        ASSERT(subsystem_cli_verdict(line, got, "SUB_SKIPPED_VERIFIED", -1, closure_hex));
        snprintf(nonce, sizeof(nonce), "%" PRIu64, audit);
        ASSERT(subsystem_cli_call(argv, argc, 0, line, &got));
        ASSERT(subsystem_cli_verdict(line, got, "SUB_RAN_PASSED_AUDIT", 0, closure_hex));
        ASSERT(subsystem_cli_call(argv, argc + 1, 0, line, &got));
        ASSERT(subsystem_cli_verdict(line, got, "SUB_RAN_PASSED_RECORDED", 0, closure_hex));
        argv[argc - 1] = "18446744073709551616";
        ASSERT(subsystem_cli_call(argv, argc, 2, line, &got) && got == 0);
        PASS();
    }
_test_next:;
    snprintf(nonce, sizeof(nonce), "%" PRIu64, warm);
    failures += (unsigned)subsystem_cli_json(root, build_hex, policy_hex, closure_hex, nonce);
    failures += (unsigned)subsystem_cli_fail_closed(root, build_hex, policy_hex);
    failures += (unsigned)subsystem_cli_failure(root, build_hex, policy_hex, closure_hex, nonce);
    return (int)failures;
}

static bool subsystem_compile(const char *root, char *const argv[])
{
    const char *cc = getenv("CC");
    if (!cc || !*cc) cc = "cc";
    char command[PATH_MAX];
    if (strlen(cc) >= sizeof(command)) return false;
    memcpy(command, cc, strlen(cc) + 1);
    char *args[24], *save = NULL;
    size_t count = 0;
    for (char *word = strtok_r(command, " \t", &save); word;
         word = strtok_r(NULL, " \t", &save)) {
        if (count == 16) return false;
        args[count++] = word;
    }
    if (!count) return false;
    for (size_t i = 1; argv[i]; ++i)
        args[count++] = argv[i];
    args[count] = NULL;
    pid_t child = fork();
    if (child == 0) {
        if (chdir(root) == 0) execvp(args[0], args);
        perror("subsystem fixture compiler");
        _exit(127);
    }
    if (child < 0) return false;
    int status;
    pid_t waited;
    do {
        waited = waitpid(child, &status, 0);
    } while (waited < 0 && errno == EINTR);
    return waited == child && WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

#define RUN(nonce, force) zcl_dev_vmmr_run_subsystem(store, root, "fixture", "test_sub_fixture", \
    "test_sub_fixture.inputs.txt", build, policy, nonce, force, &result)
static int subsystem_runner_invalid(const char *store, const char *root, const char *chain_dir,
    const char *control, const char *dep, const char *manifest, const char *marker,
    uint8_t build[32], uint8_t policy[32], uint64_t warm, uint64_t audit)
{
    unsigned failures = 0;
    struct zcl_dev_vmmr_sub_run_result result;
    TEST("subsystem runner revokes a disagreeing audit and refuses changed or unsafe inputs") {
        ASSERT(subsystem_write(control, "f"));
        ASSERT(RUN(audit, false) == SUB_RAN_FAILED && result.child_exit_code == 1);
        struct zcl_dev_vmmr_chain chain = {0};
        ASSERT(zcl_dev_vmmr_load(chain_dir, &chain, NULL, 0));
        size_t leaves = chain.leaf_count;
        zcl_dev_vmmr_release(&chain);
        ASSERT(RUN(warm, false) == SUB_RAN_FAILED && result.child_exit_code == 1);
        ASSERT(zcl_dev_vmmr_load(chain_dir, &chain, NULL, 0));
        size_t after = chain.leaf_count;
        zcl_dev_vmmr_release(&chain);
        ASSERT(after == leaves);
        /* PASS then audit FAIL must survive repeated successful cold executions. */
        ASSERT(unlink(control) == 0);
        uint8_t conflicted[32];
        memcpy(conflicted, result.key, 32);
        struct stat before, after_runs;
        ASSERT(stat(marker, &before) == 0);
        for (size_t i = 0; i < 3; ++i) {
            ASSERT_EQ(RUN(warm, false), SUB_RAN_PASSED_RECORDED);
            ASSERT(result.child_exit_code == 0 && !memcmp(result.key, conflicted, 32));
            ASSERT(stat(marker, &after_runs) == 0 && after_runs.st_size == before.st_size + (off_t)i + 1);
        }
        ASSERT(zcl_dev_vmmr_load(chain_dir, &chain, NULL, 0));
        after = chain.leaf_count;
        zcl_dev_vmmr_release(&chain);
        ASSERT(after == leaves + 3);
        policy[31] ^= 1u;
        ASSERT(RUN(warm, false) == SUB_RAN_PASSED_RECORDED);
        ASSERT(result.child_exit_code == 0 && memcmp(result.key, conflicted, 32));
        uint64_t other_warm = (result.key[0] + 1u) % 32u;
        ASSERT(RUN(other_warm, false) == SUB_SKIPPED_VERIFIED);
        policy[31] ^= 1u;

        ASSERT(subsystem_write(control, "m") && subsystem_write(dep, "fresh"));
        ASSERT(RUN(warm, false) == SUB_REFUSED_INVALID);
        ASSERT(result.child_exit_code == 0);
        ASSERT(unlink(control) == 0 && subsystem_write(dep, "fresh"));
        ASSERT(RUN(warm, false) == SUB_RAN_PASSED_RECORDED);
        ASSERT(subsystem_write(manifest, "../escape.o\n"));
        ASSERT(RUN(warm, false) == SUB_REFUSED_INVALID && result.child_exit_code == -1);
        ASSERT(subsystem_write(manifest, "unit.o\n\n"));
        ASSERT(RUN(warm, false) == SUB_REFUSED_INVALID);
        ASSERT(subsystem_write(manifest, "alias.o\n"));
        char alias[PATH_MAX];
        snprintf(alias, sizeof(alias), "%s/alias.o", root);
        ASSERT(symlink("unit.o", alias) == 0);
        ASSERT(RUN(warm, false) == SUB_REFUSED_INVALID);
        ASSERT(unlink(manifest) == 0 && symlink("unit.o", manifest) == 0);
        ASSERT(RUN(warm, false) == SUB_REFUSED_INVALID);
        PASS();
    }
_test_next:;
    return (int)failures;
}

static int subsystem_runner(void)
{
    char temp[] = P_tmpdir "/z23_sub_runner_XXXXXX";
    char canonical[PATH_MAX], root[PATH_MAX - 128];
    if (!mkdtemp(temp)) return 1;
    if (!realpath(temp, canonical) || strlen(canonical) >= sizeof(root)) {
        (void)rmdir(temp);
        return 1;
    }
    memcpy(root, canonical, strlen(canonical) + 1);
    char store[PATH_MAX], src[PATH_MAX], binary[PATH_MAX], manifest[PATH_MAX],
        obj[PATH_MAX], dep[PATH_MAX], marker[PATH_MAX], control[PATH_MAX], chain_dir[PATH_MAX];
    snprintf(store, sizeof(store), "%s/store", root);
    snprintf(chain_dir, sizeof(chain_dir), "%s/store/%s", root, ZCL_DEV_VMMR_PARENT_DIR);
    snprintf(src, sizeof(src), "%s/fixture.c", root);
    snprintf(binary, sizeof(binary), "%s/test_sub_fixture", root);
    snprintf(manifest, sizeof(manifest), "%s/test_sub_fixture.inputs.txt", root);
    snprintf(obj, sizeof(obj), "%s/unit.o", root);
    snprintf(dep, sizeof(dep), "%s/unit.d", root);
    snprintf(marker, sizeof(marker), "%s/marker", root);
    snprintf(control, sizeof(control), "%s/control", root);
    uint8_t build[32] = {1, 2}, policy[32] = {3}, initial_key[32];
    uint64_t warm, audit;
    unsigned failures = 0;
    struct zcl_dev_vmmr_sub_run_result result;
    TEST("subsystem runner records cold PASS, skips warm, and audits exactly one nonce in 32") {
        ASSERT(subsystem_write(src,
            "#include <stdio.h>\n"
            "int main(void) {\n"
            "    puts(\"fixture output\");\n"
            "    FILE *marker = fopen(\"marker\", \"ab\");\n"
            "    if (!marker || fputc('x', marker) == EOF || fclose(marker)) return 2;\n"
            "    FILE *control = fopen(\"control\", \"rb\");\n"
            "    if (!control) return 0;\n"
            "    int action = fgetc(control);\n"
            "    if (fclose(control)) return 2;\n"
            "    if (action == 'f') return 1;\n"
            "    FILE *dep = fopen(\"unit.d\", \"ab\");\n"
            "    return (!dep || fputc('x', dep) == EOF || fclose(dep)) ? 2 : 0;\n"
            "}\n"));
        ASSERT(subsystem_compile(root, (char *const[]){
            "cc", "-std=c23", "-MMD", "-MP", "-c", "fixture.c", "-o", "unit.o", NULL,
        }));
        ASSERT(subsystem_compile(root, (char *const[]){
            "cc", "unit.o", "-o", "test_sub_fixture", NULL,
        }));
        ASSERT(subsystem_write(manifest, "unit.o\n"));
        ASSERT(RUN(0, false) == SUB_RAN_PASSED_RECORDED);
        ASSERT(result.child_exit_code == 0 && result.inputs_hashed == 3);
        memcpy(initial_key, result.key, sizeof(initial_key));
        audit = result.key[0] % 32u;
        warm = (audit + 1) % 32u;
        struct stat st;
        ASSERT(stat(marker, &st) == 0 && st.st_size == 1);
        ASSERT(RUN(warm, false) == SUB_SKIPPED_VERIFIED);
        ASSERT(result.child_exit_code == -1 && !memcmp(result.key, initial_key, 32));
        ASSERT(stat(marker, &st) == 0 && st.st_size == 1);
        for (uint64_t nonce = 0; nonce < 32; ++nonce)
            ASSERT(RUN(nonce, false) == (nonce == audit ? SUB_RAN_PASSED_AUDIT : SUB_SKIPPED_VERIFIED));
        ASSERT(stat(marker, &st) == 0 && st.st_size == 2);
        ASSERT(RUN(audit, true) == SUB_RAN_PASSED_RECORDED);
        ASSERT(stat(marker, &st) == 0 && st.st_size == 3);
        failures += (unsigned)subsystem_cli(root, build, policy, result.closure_root, warm, audit);
        PASS();
    }
    TEST("subsystem runner invalidates every bound input") {
        const char *const files[] = {dep, obj, binary};
        for (size_t i = 0; i < sizeof(files) / sizeof(files[0]); ++i) {
            struct stat st;
            ASSERT(stat(files[i], &st) == 0 && flip_byte(files[i], st.st_size - 1));
            ASSERT(RUN(warm, false) == SUB_RAN_PASSED_RECORDED);
            ASSERT(memcmp(initial_key, result.key, 32));
            ASSERT(flip_byte(files[i], st.st_size - 1));
        }
        build[0] ^= 1u;
        ASSERT(RUN(warm, false) == SUB_RAN_PASSED_RECORDED);
        build[0] ^= 1u;
        policy[0] ^= 1u;
        ASSERT(RUN(warm, false) == SUB_RAN_PASSED_RECORDED);
        policy[0] ^= 1u;
        PASS();
    }
    failures += (unsigned)subsystem_runner_invalid(store, root, chain_dir, control, dep, manifest, marker,
                                                    build, policy, warm, audit);
_test_next:;
#undef RUN
    (void)test_rm_rf_recursive(temp);
    return (int)failures;
}
#endif

static bool pkg_mkdir(const char *path)
{
    return mkdir(path, 0700) == 0 || errno == EEXIST;
}

static bool pkg_write_rel(const char *dir, const char *rel, const char *body)
{
    char path[PATH_MAX];
    int n = snprintf(path, sizeof(path), "%s/%s", dir, rel);
    return n > 0 && (size_t)n < sizeof(path) && subsystem_write(path, body);
}

static bool pkg_mkdir_rel(const char *dir, const char *rel)
{
    char path[PATH_MAX];
    int n = snprintf(path, sizeof(path), "%s/%s", dir, rel);
    return n > 0 && (size_t)n < sizeof(path) && pkg_mkdir(path);
}

static bool pkg_fixture_create(const char *root, const char *name)
{
    char dir[PATH_MAX], inc_dir[128], hdr[160], src[160], priv[160], tst[160];
    int n = snprintf(dir, sizeof(dir), "%s/pkgs/%s", root, name);
    if (!pkg_mkdir_rel(root, "pkgs") || n <= 0 || (size_t)n >= sizeof(dir) || !pkg_mkdir(dir))
        return false;
    snprintf(inc_dir, sizeof(inc_dir), "include/%s", name);
    snprintf(hdr, sizeof(hdr), "include/%s/%s.h", name, name);
    snprintf(src, sizeof(src), "src/%s.c", name);
    snprintf(priv, sizeof(priv), "src/%s_priv.h", name);
    snprintf(tst, sizeof(tst), "tests/test_%s.c", name);
    const char *const dirs[] = {"include", inc_dir, "src", "tests"};
    for (size_t i = 0; i < 4; ++i)
        if (!pkg_mkdir_rel(dir, dirs[i])) return false;
    const struct { const char *rel; const char *body; } files[] = {
        {"zcode-package.json", "{\"name\":\"pkg\",\"version\":1}\n"},
        {"Makefile", "all:\n\t@true\n"},
        {"README.md", "non-canonical readme\n"},
        {hdr, "int pkg_fn(void);\n"},
        {src, "int pkg_fn(void) { return 42; }\n"},
        {priv, "#define PKG_PRIV 1\n"},
        {tst, "int main(void) { return 0; }\n"},
    };
    for (size_t i = 0; i < sizeof(files) / sizeof(files[0]); ++i)
        if (!pkg_write_rel(dir, files[i].rel, files[i].body)) return false;
    return true;
}

static int pkg_closure_soundness_tests(const char *root, const uint8_t build[32],
    const uint8_t policy[32], const uint8_t baseline[32])
{
    char dir[PATH_MAX], path[PATH_MAX], why[128];
    uint8_t digest[32], app_c1[32], app_c2[32];
    uint32_t files = 0;
    unsigned failures = 0;
    snprintf(dir, sizeof(dir), "%s/pkgs/zalpha", root);
    TEST("package closure rejects non-canonical include/src entries, nested dirs, and hashes app/") {
        ASSERT(pkg_write_rel(dir, "include/evil.h", "int evil;\n"));
        ASSERT(!zcl_dev_vmmr_package_closure(root, "zalpha", "pkgs/zalpha", build, policy,
            digest, &files, why, sizeof(why)));
        ASSERT_STR_EQ(why, "pkg_closure_non_canonical");
        snprintf(path, sizeof(path), "%s/include/evil.h", dir);
        ASSERT(unlink(path) == 0);
        ASSERT(pkg_write_rel(dir, "src/extra.inc", "int x;\n"));
        ASSERT(!zcl_dev_vmmr_package_closure(root, "zalpha", "pkgs/zalpha", build, policy,
            digest, &files, why, sizeof(why)));
        ASSERT_STR_EQ(why, "pkg_closure_non_canonical");
        snprintf(path, sizeof(path), "%s/src/extra.inc", dir);
        ASSERT(unlink(path) == 0 && pkg_write_rel(dir, "src/zalpha.h.gch", "pch\n"));
        ASSERT(!zcl_dev_vmmr_package_closure(root, "zalpha", "pkgs/zalpha", build, policy,
            digest, &files, why, sizeof(why)));
        ASSERT_STR_EQ(why, "pkg_closure_non_canonical");
        snprintf(path, sizeof(path), "%s/src/zalpha.h.gch", dir);
        ASSERT(unlink(path) == 0 && pkg_mkdir_rel(dir, "src/sub"));
        ASSERT(!zcl_dev_vmmr_package_closure(root, "zalpha", "pkgs/zalpha", build, policy,
            digest, &files, why, sizeof(why)));
        ASSERT_STR_EQ(why, "pkg_closure_non_regular");
        snprintf(path, sizeof(path), "%s/src/sub", dir);
        ASSERT(rmdir(path) == 0 && pkg_mkdir_rel(dir, "app") &&
               pkg_write_rel(dir, "app/main.c", "int main(void){return 0;}\n"));
        ASSERT(zcl_dev_vmmr_package_closure(root, "zalpha", "pkgs/zalpha", build, policy,
            app_c1, &files, why, sizeof(why)));
        ASSERT(files == 7u && memcmp(baseline, app_c1, 32) != 0);
        snprintf(path, sizeof(path), "%s/app/main.c", dir);
        ASSERT(flip_byte(path, 0));
        ASSERT(zcl_dev_vmmr_package_closure(root, "zalpha", "pkgs/zalpha", build, policy,
            app_c2, &files, why, sizeof(why)));
        ASSERT(memcmp(app_c1, app_c2, 32) != 0 && unlink(path) == 0);
        snprintf(path, sizeof(path), "%s/app", dir);
        ASSERT(rmdir(path) == 0);
        PASS();
    }
_test_next:;
    return (int)failures;
}

static int pkg_closure_alias_and_bounds_tests(const char *root, const uint8_t build[32],
    const uint8_t policy[32], const uint8_t baseline[32])
{
    static const char name63[] = "a23456789012345678901234567890123456789012345678901234567890123";
    static const char name64[] = "a234567890123456789012345678901234567890123456789012345678901234";
    uint8_t alias_b[32], alias_p[32], expected_k[32], alias_k1[32], alias_k2[32], digest[32];
    uint32_t files = 0;
    char rel63[96], why[128];
    unsigned failures = 0;
    snprintf(rel63, sizeof(rel63), "pkgs/%s", name63);
    TEST("package closure and key handle in-place output aliasing and 63-byte names") {
        memcpy(alias_b, build, 32);
        memcpy(alias_p, policy, 32);
        ASSERT(zcl_dev_vmmr_package_closure(root, "zalpha", "pkgs/zalpha", alias_b, policy,
            alias_b, &files, why, sizeof(why)));
        ASSERT(!memcmp(alias_b, baseline, 32) && files == 6u);
        ASSERT(zcl_dev_vmmr_package_closure(root, "zalpha", "pkgs/zalpha", build, alias_p,
            alias_p, &files, why, sizeof(why)));
        ASSERT(!memcmp(alias_p, baseline, 32));
        ASSERT(zcl_dev_vmmr_package_key("zalpha", baseline, policy, expected_k));
        memcpy(alias_k1, baseline, 32);
        memcpy(alias_k2, policy, 32);
        ASSERT(zcl_dev_vmmr_package_key("zalpha", alias_k1, policy, alias_k1));
        ASSERT(!memcmp(alias_k1, expected_k, 32));
        ASSERT(zcl_dev_vmmr_package_key("zalpha", baseline, alias_k2, alias_k2));
        ASSERT(!memcmp(alias_k2, expected_k, 32));
        ASSERT(pkg_fixture_create(root, name63));
        ASSERT(zcl_dev_vmmr_package_closure(root, name63, rel63, build, policy,
            digest, &files, why, sizeof(why)));
        ASSERT(files == 6u && !why[0]);
        ASSERT(zcl_dev_vmmr_package_key(name63, digest, policy, alias_k1));
        ASSERT(!zcl_dev_vmmr_package_closure(root, name64, rel63, build, policy,
            digest, &files, why, sizeof(why)));
        ASSERT_STR_EQ(why, "pkg_closure_name");
        ASSERT(!zcl_dev_vmmr_package_key(name64, baseline, policy, alias_k1));
        PASS();
    }
_test_next:;
    return (int)failures;
}

static int pkg_closure_invalid_tests(const char *root, const uint8_t build[32],
    const uint8_t policy[32])
{
    char src_link[PATH_MAX], manifest[PATH_MAX], why[128];
    uint8_t digest[32] = {9}, key[32] = {9};
    uint32_t files = 99;
    const uint8_t zero[32] = {0};
    unsigned failures = 0;
    snprintf(src_link, sizeof(src_link), "%s/pkgs/zalpha/src/evil.c", root);
    snprintf(manifest, sizeof(manifest), "%s/pkgs/zalpha/zcode-package.json", root);
    TEST("package closure rejects symlinks, missing manifest, bad names and zero roots") {
        ASSERT(symlink("zalpha.c", src_link) == 0);
        ASSERT(!zcl_dev_vmmr_package_closure(root, "zalpha", "pkgs/zalpha", build, policy,
            digest, &files, why, sizeof(why)));
        ASSERT_STR_EQ(why, "pkg_closure_non_regular");
        ASSERT(!memcmp(digest, zero, 32) && files == 0);
        ASSERT(unlink(src_link) == 0);
        ASSERT(unlink(manifest) == 0);
        ASSERT(!zcl_dev_vmmr_package_closure(root, "zalpha", "pkgs/zalpha", build, policy,
            digest, &files, why, sizeof(why)));
        ASSERT_STR_EQ(why, "pkg_closure_empty");
        ASSERT(!memcmp(digest, zero, 32) && files == 0);
        ASSERT(symlink("Makefile", manifest) == 0);
        ASSERT(!zcl_dev_vmmr_package_closure(root, "zalpha", "pkgs/zalpha", build, policy,
            digest, &files, why, sizeof(why)));
        ASSERT_STR_EQ(why, "pkg_closure_non_regular");
        ASSERT(unlink(manifest) == 0 && subsystem_write(manifest, "{\"name\":\"pkg\",\"version\":1}\n"));
        ASSERT(!zcl_dev_vmmr_package_closure(root, "0bad", "pkgs/zalpha", build, policy,
            digest, &files, why, sizeof(why)));
        ASSERT(!zcl_dev_vmmr_package_closure(root, "Bad", "pkgs/zalpha", build, policy,
            digest, &files, why, sizeof(why)));
        ASSERT(!zcl_dev_vmmr_package_closure(root, "zalpha", "../pkgs/zalpha", build, policy,
            digest, &files, why, sizeof(why)));
        ASSERT(!zcl_dev_vmmr_package_closure(root, "zalpha", "pkgs/zalpha", zero, policy,
            digest, &files, why, sizeof(why)));
        ASSERT(!zcl_dev_vmmr_package_key("0bad", build, policy, key));
        ASSERT(!zcl_dev_vmmr_package_key("zalpha", zero, policy, key) && !memcmp(key, zero, 32));
        ASSERT(!zcl_dev_vmmr_package_key("zalpha", build, zero, key) && !memcmp(key, zero, 32));
        PASS();
    }
_test_next:;
    return (int)failures;
}

static int pkg_closure_tests(const char *root)
{
    uint8_t build[32] = {0x11, 0x22}, policy[32] = {0x33, 0x44};
    uint8_t c1[32], c2[32], changed[32], k1[32], k2[32];
    uint32_t f1 = 0, f2 = 0;
    char path[PATH_MAX], why[128];
    unsigned failures = 0;
    TEST("package closure is deterministic and sensitive to sources, build id and policy") {
        ASSERT(pkg_fixture_create(root, "zalpha"));
        ASSERT(zcl_dev_vmmr_package_closure(root, "zalpha", "pkgs/zalpha", build, policy,
            c1, &f1, why, sizeof(why)));
        ASSERT(zcl_dev_vmmr_package_closure(root, "zalpha", "pkgs/zalpha", build, policy,
            c2, &f2, why, sizeof(why)));
        ASSERT(!memcmp(c1, c2, 32) && f1 == 6u && f2 == 6u && !why[0]);
        snprintf(path, sizeof(path), "%s/pkgs/zalpha/README.md", root);
        ASSERT(flip_byte(path, 0));
        ASSERT(zcl_dev_vmmr_package_closure(root, "zalpha", "pkgs/zalpha", build, policy,
            c2, &f2, why, sizeof(why)));
        ASSERT(!memcmp(c1, c2, 32) && f2 == 6u);
        snprintf(path, sizeof(path), "%s/pkgs/zalpha/src/zalpha.c", root);
        ASSERT(flip_byte(path, 0));
        ASSERT(zcl_dev_vmmr_package_closure(root, "zalpha", "pkgs/zalpha", build, policy,
            changed, &f2, why, sizeof(why)));
        ASSERT(memcmp(c1, changed, 32) != 0);
        ASSERT(flip_byte(path, 0));
        build[0] ^= 1u;
        ASSERT(zcl_dev_vmmr_package_closure(root, "zalpha", "pkgs/zalpha", build, policy,
            changed, &f2, why, sizeof(why)));
        ASSERT(memcmp(c1, changed, 32) != 0);
        build[0] ^= 1u;
        policy[0] ^= 1u;
        ASSERT(zcl_dev_vmmr_package_closure(root, "zalpha", "pkgs/zalpha", build, policy,
            changed, &f2, why, sizeof(why)));
        ASSERT(memcmp(c1, changed, 32) != 0);
        policy[0] ^= 1u;
        ASSERT(zcl_dev_vmmr_package_key("zalpha", c1, policy, k1));
        ASSERT(zcl_dev_vmmr_package_key("zalpha", c1, policy, k2) && !memcmp(k1, k2, 32));
        ASSERT(zcl_dev_vmmr_package_key("zbeta", c1, policy, k2) && memcmp(k1, k2, 32) != 0);
        PASS();
    }
_test_next:;
    if (!failures) failures += (unsigned)pkg_closure_invalid_tests(root, build, policy);
    if (!failures) failures += (unsigned)pkg_closure_soundness_tests(root, build, policy, c1);
    if (!failures) failures += (unsigned)pkg_closure_alias_and_bounds_tests(root, build, policy, c1);
    return (int)failures;
}

static bool pkg_summary_is(const struct zcl_dev_vmmr_pkg_cone_summary *sum,
    size_t total, size_t reused, size_t cold_audit, size_t cold_miss)
{
    return sum->total == total && sum->reused == reused &&
           sum->cold_audit == cold_audit && sum->cold_miss == cold_miss;
}

static int pkg_cone_fault_tests(const char *root, const char *store,
    const struct zcl_dev_vmmr_pkg_spec pkgs[3], const uint8_t build[32], const uint8_t policy[32])
{
    struct zcl_dev_vmmr_pkg_spec dup_pkgs[2] = {pkgs[0], pkgs[0]};
    struct zcl_dev_vmmr_pkg_result results[3];
    struct zcl_dev_vmmr_pkg_cone_summary summary;
    struct zcl_dev_rootless_vmmr_pin head;
    char pin_path[PATH_MAX], why[128];
    unsigned failures = 0;
    int pn = snprintf(pin_path, sizeof(pin_path), "%s/%s/%s",
        store, ZCL_DEV_VMMR_PARENT_DIR, ZCL_DEV_ROOTLESS_VMMR_PIN);
    TEST("package cone rejects duplicate names and fails closed on tampered VMMR head pin") {
        ASSERT(pn > 0 && (size_t)pn < sizeof(pin_path));
        ASSERT(!zcl_dev_vmmr_package_cone_admit("cone_src", root, dup_pkgs, 2, build, policy,
            results, &summary, &head, why, sizeof(why)));
        ASSERT_STR_EQ(why, "pkg_cone_duplicate");
        ASSERT(summary.total == 0 && head.leaf_count == 0);
        ASSERT(flip_byte(pin_path, 0));
        ASSERT(zcl_dev_vmmr_package_cone_admit("cone_src", root, pkgs, 3, build, policy,
            results, &summary, &head, why, sizeof(why)));
        ASSERT_STR_EQ(why, "verdict_pin_chain_mismatch");
        ASSERT(head.leaf_count == 0 && pkg_summary_is(&summary, 3, 0, 0, 3));
        ASSERT(!results[0].skipped && !results[1].skipped && !results[2].skipped);
        ASSERT(!results[0].cold_audit && !results[1].cold_audit && !results[2].cold_audit);
        ASSERT(flip_byte(pin_path, 0));
        ASSERT(zcl_dev_vmmr_package_cone_admit("cone_src", root, pkgs, 3, build, policy,
            results, &summary, &head, why, sizeof(why)));
        ASSERT(!why[0] && pkg_summary_is(&summary, 3, 2, 1, 0));
        PASS();
    }
_test_next:;
    return (int)failures;
}

static int pkg_cone_mutation_tests(const char *root, const struct zcl_dev_vmmr_pkg_spec pkgs[3],
    const struct zcl_dev_rootless_vmmr_group *gamma_leaf,
    const uint8_t build[32], const uint8_t policy[32])
{
    char alpha_src[PATH_MAX], why[128];
    struct zcl_dev_vmmr_pkg_result res[3];
    struct zcl_dev_vmmr_pkg_cone_summary sum;
    struct zcl_dev_rootless_vmmr_pin issued = {0}, head = {0};
    unsigned failures = 0;
    int an = snprintf(alpha_src, sizeof(alpha_src), "%s/pkgs/zalpha/src/zalpha.c", root);
    TEST("mutating 1 byte invalidates only that package while unchanged packages stay reusable") {
        ASSERT(an > 0 && (size_t)an < sizeof(alpha_src));
        ASSERT(flip_byte(alpha_src, 0));
        ASSERT(zcl_dev_vmmr_package_cone_admit("cone_src", root, pkgs, 3, build, policy,
            res, &sum, &head, why, sizeof(why)));
        ASSERT(!res[0].skipped && !res[0].cold_audit && res[1].cold_audit && !res[2].skipped);
        ASSERT(pkg_summary_is(&sum, 3, 0, 1, 2));
        ASSERT(zcl_dev_rootless_vmmr_issue_parent_leaves(gamma_leaf, 1, true, true,
            &issued, why, sizeof(why)));
        ASSERT(zcl_dev_vmmr_package_cone_admit("cone_src", root, pkgs, 3, build, policy,
            res, &sum, &head, why, sizeof(why)));
        ASSERT(!res[0].skipped && !res[0].cold_audit && pkg_summary_is(&sum, 3, 1, 1, 1));
        ASSERT(res[1].skipped != res[2].skipped && res[1].cold_audit != res[2].cold_audit);
        ASSERT(flip_byte(alpha_src, 0));
        ASSERT(zcl_dev_vmmr_package_cone_admit("cone_src", root, pkgs, 3, build, policy,
            res, &sum, &head, why, sizeof(why)));
        ASSERT(pkg_summary_is(&sum, 3, 2, 1, 0));
        PASS();
    }
_test_next:;
    return (int)failures;
}

static int pkg_cone_admit_tests(const char *root)
{
    char store[PATH_MAX], why[128];
    uint8_t build[32] = {0x51, 0x62}, policy[32] = {0x73, 0x84};
    struct zcl_dev_vmmr_pkg_spec pkgs[3] = {
        {"zalpha", "pkgs/zalpha"}, {"zbeta", "pkgs/zbeta"}, {"zgamma", "pkgs/zgamma"},
    };
    struct zcl_dev_vmmr_pkg_result res[3];
    struct zcl_dev_vmmr_pkg_cone_summary sum;
    struct zcl_dev_rootless_vmmr_pin issued = {0}, head = {0};
    struct zcl_dev_rootless_vmmr_group leaves[3] = {0};
    unsigned failures = 0;
    snprintf(store, sizeof(store), "%s/pkg-cone-vmmr", root);
    TEST("package cone starts cold and admits parent-issued PASS packages with 1-in-32 audit") {
        ASSERT(pkg_fixture_create(root, "zbeta") && pkg_fixture_create(root, "zgamma"));
        ASSERT(setenv(ZCL_DEV_VMMR_ENV, store, 1) == 0);
        ASSERT(setenv("ZCL_DEV_PROOF_ROOTLESS", "1", 1) == 0);
        ASSERT(setenv(ZCL_DEV_VMMR_SKIP_ENV, "1", 1) == 0);
        ASSERT(zcl_dev_vmmr_package_cone_admit("cone_src", root, pkgs, 3, build, policy,
            res, &sum, &head, why, sizeof(why)));
        ASSERT(pkg_summary_is(&sum, 3, 0, 0, 3) && head.leaf_count == 0);
        for (size_t i = 0; i < 3; ++i) {
            snprintf(leaves[i].name, sizeof(leaves[i].name),
                     ZCL_DEV_VMMR_PKG_GROUP_PREFIX "%s", pkgs[i].package_name);
            memcpy(leaves[i].key, res[i].key, 32);
        }
        ASSERT(zcl_dev_rootless_vmmr_issue_parent_leaves(leaves, 2, true, true,
            &issued, why, sizeof(why)));
        ASSERT(issued.leaf_count == 2);
        ASSERT(zcl_dev_vmmr_package_cone_admit("cone_src", root, pkgs, 3, build, policy,
            res, &sum, &head, why, sizeof(why)));
        ASSERT(!why[0] && head.leaf_count == 2 && !memcmp(head.root, issued.root, 32));
        ASSERT(pkg_summary_is(&sum, 3, 1, 1, 1));
        ASSERT(res[0].skipped != res[1].skipped && res[0].cold_audit != res[1].cold_audit);
        ASSERT(!res[2].skipped && !res[2].cold_audit);
        PASS();
    }
_test_next:;
    if (!failures) failures += (unsigned)pkg_cone_mutation_tests(root, pkgs, &leaves[2], build, policy);
    if (!failures) failures += (unsigned)pkg_cone_fault_tests(root, store, pkgs, build, policy);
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
    if (!result) result = parent_vmmr_conflict(canonical);
    if (!result) result = pkg_closure_tests(canonical);
    if (!result) result = pkg_cone_admit_tests(canonical);
#if !defined(__APPLE__)
    if (!result) result = subsystem_runner();
#endif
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
