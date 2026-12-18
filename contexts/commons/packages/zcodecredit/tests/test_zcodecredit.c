/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zcodecredit/zcodecredit.h"
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

static int failures;

#define CHECK(cond)                                                              \
    do {                                                                         \
        if (!(cond)) {                                                           \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);     \
            failures++;                                                          \
        }                                                                        \
    } while (0)

static struct zcc_ledger ledger;
static struct zcc_ledger ledger_b;
static struct zcc_ledger ledger_c;

static void fill_id(uint8_t id[ZCC_ID_BYTES], uint8_t tag)
{
    memset(id, 0, ZCC_ID_BYTES);
    id[0] = tag;
}

static struct zcc_policy make_policy(void)
{
    struct zcc_policy p;
    memset(&p, 0, sizeof p);
    fill_id(p.verifier_ids[0], 0xA1);
    p.verifier_count = 1u;
    p.storage_per_pkg_bytes = 1000u;
    p.storage_per_repro_bytes = 200u;
    p.bw_per_pkg_bytes = 50u;
    p.bw_per_repro_bytes = 10u;
    p.min_quorum = 2u;
    p.max_grants_per_epoch = 3u;
    p.epoch_credit_cap_bytes = 1500u;
    p.lease_epochs = 2u;
    return p;
}

static struct zcc_receipt make_receipt(uint8_t contributor, uint8_t package,
                                       enum zcc_kind kind, uint64_t epoch)
{
    struct zcc_receipt r;
    memset(&r, 0, sizeof r);
    fill_id(r.contributor_id, contributor);
    fill_id(r.package_root, package);
    fill_id(r.verifier_id, 0xA1);
    r.kind = kind;
    r.quorum_count = 2u;
    r.tests_passed = true;
    r.epoch = epoch;
    return r;
}

static void test_policy_refusals(void)
{
    struct zcc_policy p = make_policy();
    struct zcc_policy zero;
    memset(&zero, 0, sizeof zero);

    CHECK(zcc_ledger_init(NULL, &p) == ZCC_ERR_NULL);
    CHECK(zcc_ledger_init(&ledger, NULL) == ZCC_ERR_NULL);
    CHECK(zcc_ledger_init(&ledger, &zero) == ZCC_ERR_POLICY);
    CHECK(ledger.policy.lease_epochs == 0u);
    CHECK(ledger.count == 0u);

    struct zcc_policy q = p;
    q.verifier_count = 0u;
    CHECK(zcc_ledger_init(&ledger, &q) == ZCC_ERR_POLICY);
    q = p;
    q.verifier_count = ZCC_MAX_VERIFIERS + 1u;
    CHECK(zcc_ledger_init(&ledger, &q) == ZCC_ERR_POLICY);
    q = p;
    q.lease_epochs = 0u;
    CHECK(zcc_ledger_init(&ledger, &q) == ZCC_ERR_POLICY);
    q = p;
    q.min_quorum = 0u;
    CHECK(zcc_ledger_init(&ledger, &q) == ZCC_ERR_POLICY);
    q = p;
    memset(q.verifier_ids[0], 0, ZCC_ID_BYTES);
    CHECK(zcc_ledger_init(&ledger, &q) == ZCC_ERR_POLICY);
    q = p;
    q.storage_per_pkg_bytes = 0u;
    CHECK(zcc_ledger_init(&ledger, &q) == ZCC_ERR_POLICY);

    CHECK(zcc_ledger_init(&ledger, &p) == ZCC_OK);
}

static void test_admit_and_entitle(void)
{
    struct zcc_policy p = make_policy();
    struct zcc_entitlement e;
    struct zcc_receipt pkg = make_receipt(1u, 0x10u, ZCC_KIND_C23_PACKAGE, 0u);
    struct zcc_receipt rep = make_receipt(1u, 0x11u, ZCC_KIND_REPRO_ATTEST, 0u);

    CHECK(zcc_ledger_init(&ledger, &p) == ZCC_OK);
    CHECK(zcc_admit_receipt(&ledger, &pkg) == ZCC_OK);
    CHECK(zcc_query_entitlement(&ledger, pkg.contributor_id, &e) == ZCC_OK);
    CHECK(e.storage_quota_bytes == 1000u);
    CHECK(e.bandwidth_credit_bytes == 50u);
    CHECK(e.active_grants == 1u);

    CHECK(zcc_admit_receipt(&ledger, &rep) == ZCC_OK);
    CHECK(zcc_query_entitlement(&ledger, rep.contributor_id, &e) == ZCC_OK);
    CHECK(e.storage_quota_bytes == 1200u);
    CHECK(e.bandwidth_credit_bytes == 60u);
    CHECK(e.active_grants == 2u);
}

static void test_fail_closed_refusals(void)
{
    struct zcc_policy p = make_policy();
    struct zcc_entitlement before, after;
    struct zcc_receipt good = make_receipt(1u, 0x10u, ZCC_KIND_C23_PACKAGE, 0u);
    struct zcc_receipt r;

    CHECK(zcc_ledger_init(&ledger, &p) == ZCC_OK);
    CHECK(zcc_admit_receipt(&ledger, &good) == ZCC_OK);
    CHECK(zcc_query_entitlement(&ledger, good.contributor_id, &before) == ZCC_OK);

    r = make_receipt(2u, 0x20u, ZCC_KIND_C23_PACKAGE, 0u);
    fill_id(r.verifier_id, 0xB2);
    CHECK(zcc_admit_receipt(&ledger, &r) == ZCC_ERR_UNKNOWN_VERIFIER);

    r = make_receipt(2u, 0x21u, ZCC_KIND_C23_PACKAGE, 0u);
    r.tests_passed = false;
    CHECK(zcc_admit_receipt(&ledger, &r) == ZCC_ERR_TESTS_FAILED);

    r = make_receipt(2u, 0x22u, ZCC_KIND_C23_PACKAGE, 0u);
    r.quorum_count = 1u;
    CHECK(zcc_admit_receipt(&ledger, &r) == ZCC_ERR_QUORUM);

    r = make_receipt(0u, 0x23u, ZCC_KIND_C23_PACKAGE, 0u);
    CHECK(zcc_admit_receipt(&ledger, &r) == ZCC_ERR_ZERO_ID);
    r = make_receipt(2u, 0u, ZCC_KIND_C23_PACKAGE, 0u);
    CHECK(zcc_admit_receipt(&ledger, &r) == ZCC_ERR_ZERO_ID);
    r = make_receipt(2u, 0x24u, ZCC_KIND_C23_PACKAGE, 0u);
    memset(r.verifier_id, 0, ZCC_ID_BYTES);
    CHECK(zcc_admit_receipt(&ledger, &r) == ZCC_ERR_ZERO_ID);

    r = make_receipt(2u, 0x25u, ZCC_KIND_C23_PACKAGE, 0u);
    r.kind = (enum zcc_kind)0;
    CHECK(zcc_admit_receipt(&ledger, &r) == ZCC_ERR_KIND);
    r.kind = (enum zcc_kind)9;
    CHECK(zcc_admit_receipt(&ledger, &r) == ZCC_ERR_KIND);

    r = make_receipt(2u, 0x26u, ZCC_KIND_C23_PACKAGE, 5u);
    CHECK(zcc_admit_receipt(&ledger, &r) == ZCC_ERR_EPOCH);

    r = good;
    CHECK(zcc_admit_receipt(&ledger, &r) == ZCC_ERR_DUPLICATE);
    r.kind = ZCC_KIND_TEST_FIX;
    CHECK(zcc_admit_receipt(&ledger, &r) == ZCC_OK);

    CHECK(zcc_admit_receipt(NULL, &good) == ZCC_ERR_NULL);
    CHECK(zcc_admit_receipt(&ledger, NULL) == ZCC_ERR_NULL);

    CHECK(ledger.count == 2u);
    CHECK(zcc_query_entitlement(&ledger, good.contributor_id, &after) == ZCC_OK);
    CHECK(after.storage_quota_bytes == before.storage_quota_bytes + 200u);
    CHECK(after.active_grants == before.active_grants + 1u);
}

static void test_epoch_credit_cap(void)
{
    struct zcc_policy p = make_policy();
    struct zcc_entitlement e;
    struct zcc_receipt pkg = make_receipt(1u, 0x10u, ZCC_KIND_C23_PACKAGE, 0u);
    struct zcc_receipt rep = make_receipt(1u, 0x11u, ZCC_KIND_REPRO_ATTEST, 0u);
    struct zcc_receipt over = make_receipt(1u, 0x12u, ZCC_KIND_C23_PACKAGE, 0u);

    CHECK(zcc_ledger_init(&ledger, &p) == ZCC_OK);
    CHECK(zcc_admit_receipt(&ledger, &pkg) == ZCC_OK);
    CHECK(zcc_admit_receipt(&ledger, &rep) == ZCC_OK);
    /* 1050 + 210 = 1260 awarded; another 1050 would reach 2310 > 1500. */
    CHECK(zcc_admit_receipt(&ledger, &over) == ZCC_ERR_EPOCH_CAP);
    CHECK(zcc_query_entitlement(&ledger, pkg.contributor_id, &e) == ZCC_OK);
    CHECK(e.active_grants == 2u);
    CHECK(e.storage_quota_bytes == 1200u);
}

static void test_exact_cap_and_contributor_isolation(void)
{
    struct zcc_policy p = make_policy();
    struct zcc_entitlement e;
    struct zcc_receipt pkg = make_receipt(1u, 0x10u, ZCC_KIND_C23_PACKAGE, 0u);
    struct zcc_receipt other = make_receipt(5u, 0x10u, ZCC_KIND_C23_PACKAGE, 0u);

    /* Credit landing exactly on the cap is admitted. */
    p.epoch_credit_cap_bytes = 1050u;
    CHECK(zcc_ledger_init(&ledger_c, &p) == ZCC_OK);
    CHECK(zcc_admit_receipt(&ledger_c, &pkg) == ZCC_OK);
    CHECK(zcc_query_entitlement(&ledger_c, pkg.contributor_id, &e) == ZCC_OK);
    CHECK(e.storage_quota_bytes + e.bandwidth_credit_bytes == 1050u);

    /* Same package and kind from another contributor is a distinct key. */
    p = make_policy();
    CHECK(zcc_ledger_init(&ledger_c, &p) == ZCC_OK);
    CHECK(zcc_admit_receipt(&ledger_c, &pkg) == ZCC_OK);
    CHECK(zcc_admit_receipt(&ledger_c, &other) == ZCC_OK);
    CHECK(ledger_c.count == 2u);
}

static void test_epoch_grant_count_cap(void)
{
    struct zcc_policy p = make_policy();
    struct zcc_entitlement e;
    struct zcc_receipt r;
    unsigned i;

    p.epoch_credit_cap_bytes = UINT64_MAX;
    CHECK(zcc_ledger_init(&ledger_b, &p) == ZCC_OK);
    for (i = 0; i < 3u; ++i) {
        r = make_receipt(2u, (uint8_t)(0x30u + i), ZCC_KIND_REPRO_ATTEST, 0u);
        CHECK(zcc_admit_receipt(&ledger_b, &r) == ZCC_OK);
    }
    r = make_receipt(2u, 0x40u, ZCC_KIND_REPRO_ATTEST, 0u);
    CHECK(zcc_admit_receipt(&ledger_b, &r) == ZCC_ERR_EPOCH_CAP);
    CHECK(zcc_query_entitlement(&ledger_b, r.contributor_id, &e) == ZCC_OK);
    CHECK(e.active_grants == 3u);

    /* A different contributor keeps its own per-epoch budget. */
    r = make_receipt(3u, 0x41u, ZCC_KIND_REPRO_ATTEST, 0u);
    CHECK(zcc_admit_receipt(&ledger_b, &r) == ZCC_OK);
}

static void test_lease_expiry(void)
{
    struct zcc_policy p = make_policy();
    struct zcc_entitlement e;
    struct zcc_receipt r = make_receipt(1u, 0x20u, ZCC_KIND_C23_PACKAGE, 0u);

    CHECK(zcc_ledger_init(&ledger_c, &p) == ZCC_OK);
    CHECK(zcc_admit_receipt(&ledger_c, &r) == ZCC_OK);

    CHECK(zcc_advance_epoch(&ledger_c, 1u) == ZCC_OK);
    CHECK(zcc_query_entitlement(&ledger_c, r.contributor_id, &e) == ZCC_OK);
    CHECK(e.storage_quota_bytes == 1000u);
    CHECK(e.bandwidth_credit_bytes == 50u);
    CHECK(e.active_grants == 1u);

    CHECK(zcc_advance_epoch(&ledger_c, 1u) == ZCC_ERR_EPOCH);
    CHECK(zcc_advance_epoch(&ledger_c, 0u) == ZCC_ERR_EPOCH);
    CHECK(zcc_advance_epoch(NULL, 2u) == ZCC_ERR_NULL);

    /* lease_epochs = 2: the grant from epoch 0 is gone at epoch 2. */
    CHECK(zcc_advance_epoch(&ledger_c, 2u) == ZCC_OK);
    CHECK(zcc_query_entitlement(&ledger_c, r.contributor_id, &e) == ZCC_OK);
    CHECK(e.storage_quota_bytes == 0u);
    CHECK(e.bandwidth_credit_bytes == 0u);
    CHECK(e.active_grants == 0u);

    /* Dedup outlives the lease: replaying the old package earns nothing. */
    CHECK(zcc_admit_receipt(&ledger_c, &r) == ZCC_ERR_EPOCH);
    r.epoch = 2u;
    CHECK(zcc_admit_receipt(&ledger_c, &r) == ZCC_ERR_DUPLICATE);

    r = make_receipt(1u, 0x21u, ZCC_KIND_C23_PACKAGE, 2u);
    CHECK(zcc_admit_receipt(&ledger_c, &r) == ZCC_OK);
    CHECK(zcc_query_entitlement(&ledger_c, r.contributor_id, &e) == ZCC_OK);
    CHECK(e.storage_quota_bytes == 1000u);
    CHECK(e.active_grants == 1u);
}

static void test_query_refusals(void)
{
    struct zcc_entitlement e;
    uint8_t id[ZCC_ID_BYTES];
    memset(&e, 0xAB, sizeof e);
    fill_id(id, 1u);

    CHECK(zcc_query_entitlement(NULL, id, &e) == ZCC_ERR_NULL);
    CHECK(e.storage_quota_bytes == 0u && e.bandwidth_credit_bytes == 0u);
    CHECK(e.active_grants == 0u);
    CHECK(zcc_query_entitlement(&ledger, NULL, &e) == ZCC_ERR_NULL);
    CHECK(zcc_query_entitlement(&ledger, id, NULL) == ZCC_ERR_NULL);
    memset(id, 0, sizeof id);
    CHECK(zcc_query_entitlement(&ledger, id, &e) == ZCC_ERR_ZERO_ID);
    CHECK(e.active_grants == 0u);
}

static void test_credit_overflow(void)
{
    struct zcc_policy p = make_policy();
    struct zcc_receipt r = make_receipt(1u, 0x50u, ZCC_KIND_C23_PACKAGE, 0u);

    p.storage_per_pkg_bytes = UINT64_MAX;
    p.bw_per_pkg_bytes = 1u;
    p.epoch_credit_cap_bytes = UINT64_MAX;
    CHECK(zcc_ledger_init(&ledger_b, &p) == ZCC_OK);
    CHECK(zcc_admit_receipt(&ledger_b, &r) == ZCC_ERR_OVERFLOW);
    CHECK(ledger_b.count == 0u);
}

static void check_query_error(const uint8_t *id, enum zcc_status expected)
{
    struct zcc_entitlement e;
    memset(&e, 0xFF, sizeof e);
    CHECK(zcc_query_entitlement(&ledger, id, &e) == expected);
    CHECK(e.storage_quota_bytes == 0u);
    CHECK(e.bandwidth_credit_bytes == 0u);
    CHECK(e.active_grants == 0u);
}

static void test_ledger_bounds(void)
{
    struct zcc_policy p = make_policy();
    struct zcc_receipt r = make_receipt(1u, 2u, ZCC_KIND_C23_PACKAGE, 0u);
    CHECK(zcc_ledger_init(&ledger, &p) == ZCC_OK);
    CHECK(zcc_admit_receipt(&ledger, &r) == ZCC_OK);
    ledger.grants[0].receipt.epoch = UINT64_MAX;
    check_query_error(r.contributor_id, ZCC_ERR_EPOCH);
    CHECK(zcc_ledger_init(&ledger, &ledger.policy) == ZCC_OK);
    CHECK(ledger.count == 0u);
    ledger.count = ZCC_MAX_RECEIPTS + 1u;
    CHECK(zcc_admit_receipt(&ledger, &r) == ZCC_ERR_CAPACITY);
    check_query_error(r.contributor_id, ZCC_ERR_CAPACITY);
    ledger.count = 0u;
    ledger.policy.verifier_count = ZCC_MAX_VERIFIERS + 1u;
    CHECK(zcc_admit_receipt(&ledger, &r) == ZCC_ERR_POLICY);
    CHECK(zcc_advance_epoch(&ledger, 1u) == ZCC_ERR_POLICY);
    check_query_error(r.contributor_id, ZCC_ERR_POLICY);
}

static void test_sum_overflow(uint64_t storage, uint64_t bandwidth)
{
    struct zcc_policy p = make_policy();
    struct zcc_receipt r = make_receipt(1u, 2u, ZCC_KIND_C23_PACKAGE, 0u);
    p.epoch_credit_cap_bytes = UINT64_MAX;
    p.storage_per_pkg_bytes = storage;
    p.bw_per_pkg_bytes = bandwidth;
    CHECK(zcc_ledger_init(&ledger, &p) == ZCC_OK);
    CHECK(zcc_admit_receipt(&ledger, &r) == ZCC_OK);
    r.package_root[1] = 1u;
    CHECK(zcc_admit_receipt(&ledger, &r) == ZCC_ERR_OVERFLOW);
    CHECK(ledger.count == 1u);
    CHECK(zcc_advance_epoch(&ledger, 1u) == ZCC_OK);
    r.epoch = 1u;
    CHECK(zcc_admit_receipt(&ledger, &r) == ZCC_OK);
    check_query_error(r.contributor_id, ZCC_ERR_OVERFLOW);
    CHECK(zcc_advance_epoch(&ledger, 2u) == ZCC_OK);
    struct zcc_entitlement e;
    CHECK(zcc_query_entitlement(&ledger, r.contributor_id, &e) == ZCC_OK);
    CHECK(e.storage_quota_bytes == storage);
    CHECK(e.bandwidth_credit_bytes == bandwidth);
    CHECK(e.active_grants == 1u);
}

static void test_capacity_bound(void)
{
    struct zcc_policy p = make_policy();
    struct zcc_receipt r;
    unsigned i;

    /* Above the table size, so the table bound is what refuses the last one. */
    p.max_grants_per_epoch = ZCC_MAX_RECEIPTS + 1u;
    p.epoch_credit_cap_bytes = UINT64_MAX;
    p.bw_per_pkg_bytes = 0u;
    p.storage_per_pkg_bytes = 1u;
    CHECK(zcc_ledger_init(&ledger_b, &p) == ZCC_OK);
    for (i = 0; i < ZCC_MAX_RECEIPTS; ++i) {
        r = make_receipt(4u, 0x30u, ZCC_KIND_C23_PACKAGE, 0u);
        r.package_root[1] = (uint8_t)(i >> 8);
        r.package_root[2] = (uint8_t)(i & 0xFFu);
        CHECK(zcc_admit_receipt(&ledger_b, &r) == ZCC_OK);
    }
    r = make_receipt(4u, 0x31u, ZCC_KIND_C23_PACKAGE, 0u);
    CHECK(zcc_admit_receipt(&ledger_b, &r) == ZCC_ERR_CAPACITY);
    CHECK(ledger_b.count == ZCC_MAX_RECEIPTS);
}

int main(void)
{
    uint64_t digest = UINT64_C(14695981039346656037);
    for (unsigned i = 0; i < 256; ++i) {
        unsigned v = zcodecredit_value(i);
        if (v != i) return 1;
        digest = (digest ^ (uint8_t)v) * UINT64_C(1099511628211);
    }
    printf("%016" PRIx64 "\n", digest);

    test_policy_refusals();
    test_admit_and_entitle();
    test_fail_closed_refusals();
    test_epoch_credit_cap();
    test_exact_cap_and_contributor_isolation();
    test_epoch_grant_count_cap();
    test_lease_expiry();
    test_query_refusals();
    test_credit_overflow();
    test_ledger_bounds();
    test_sum_overflow(UINT64_MAX, 0u);
    test_sum_overflow(1u, UINT64_MAX - 1u);
    test_capacity_bound();

    if (failures != 0) {
        fprintf(stderr, "%d check(s) failed\n", failures);
        return 1;
    }
    return 0;
}
