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
