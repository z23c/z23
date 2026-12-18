/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zhostpolicy/zhostpolicy.h"
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

static uint64_t digest = UINT64_C(14695981039346656037);
static int failures;

static void check_at(int got, int want, int line)
{
    digest = (digest ^ (uint8_t)got) * UINT64_C(1099511628211);
    if (got != want) {
        fprintf(stderr, "line %d: got %d want %d\n", line, got, want);
        ++failures;
    }
}
#define CHECK(got, want) check_at((int)(got), (int)(want), __LINE__)

/* Trusted reviewers are {1} and {2}; {9} is a stranger. */
static const uint8_t pair[2][ZHP_ID_BYTES] = {{1}, {2}};
static const uint8_t twice[2][ZHP_ID_BYTES] = {{1}, {1}};
static const uint8_t mixed[2][ZHP_ID_BYTES] = {{1}, {9}};
static const uint8_t padded[3][ZHP_ID_BYTES] = {{1}, {1}, {2}};
static const uint8_t zero_id[ZHP_ID_BYTES];

static struct zhp_policy fresh_policy(void)
{
    struct zhp_policy p;
    CHECK(zhp_init(&p), ZHP_OK);
    CHECK(zhp_trust_attestor(&p, pair[0]), ZHP_OK);
    CHECK(zhp_trust_attestor(&p, pair[1]), ZHP_OK);
    return p;
}

static struct zhp_submission good_asset(void)
{
    return (struct zhp_submission){
        .asset_root = {3},
        .uploader_id = {4},
        .license_bit = ZHP_LICENSE_PUBLIC_DOMAIN,
        .media_bit = ZHP_MEDIA_VIDEO_MP4,
        .bytes = 1000,
        .rating = ZHP_RATING_FAMILY_SAFE,
        .attestor_ids = pair,
        .attestor_count = 2,
        .uploader_credit_bytes = 5000,
        .uploader_used_bytes = 100,
    };
}

#define EXPECT(want, change)                                \
    do {                                                    \
        struct zhp_submission a = good_asset();             \
        change;                                             \
        CHECK(zhp_evaluate_asset(&p, &a), (want));          \
    } while (0)

static void test_defaults(void)
{
    struct zhp_policy p;
    CHECK(zhp_init(NULL), ZHP_ERR_INVALID);
    CHECK(zhp_init(&p), ZHP_OK);
    CHECK(p.require_family_safe, true);
    CHECK(p.require_code_credit, true);
    CHECK(p.allowed_media_mask & ZHP_MEDIA_EXECUTABLE, 0);
    CHECK(p.max_asset_bytes == ZHP_DEFAULT_MAX_ASSET_BYTES, true);
    /* No reviewer is trusted until the host says so. */
    EXPECT(ZHP_REFUSE_INSUFFICIENT_ATTESTORS, (void)0);
}

static void test_content(void)
{
    struct zhp_policy p = fresh_policy();
    EXPECT(ZHP_ADMIT, (void)0);
    EXPECT(ZHP_ADMIT, a.media_bit = ZHP_MEDIA_GLB_MESH);
    EXPECT(ZHP_REFUSE_NOT_FAMILY_SAFE, a.rating = ZHP_RATING_UNRATED);
    EXPECT(ZHP_REFUSE_NOT_FAMILY_SAFE, a.rating = ZHP_RATING_TEEN);
    EXPECT(ZHP_REFUSE_NOT_FAMILY_SAFE, a.rating = ZHP_RATING_MATURE);
    EXPECT(ZHP_REFUSE_LICENSE, a.license_bit = 1u << 6);
    EXPECT(ZHP_REFUSE_MEDIA_TYPE, a.media_bit = ZHP_MEDIA_EXECUTABLE);
    EXPECT(ZHP_REFUSE_MEDIA_TYPE, a.media_bit = UINT32_C(1) << 20);
    EXPECT(ZHP_ADMIT, a.uploader_credit_bytes = UINT64_MAX;
           a.bytes = ZHP_DEFAULT_MAX_ASSET_BYTES);
    EXPECT(ZHP_REFUSE_OVERSIZED, a.bytes = ZHP_DEFAULT_MAX_ASSET_BYTES + 1);
    p.allowed_license_mask = UINT32_MAX;
    p.allowed_media_mask = UINT32_MAX;
    EXPECT(ZHP_REFUSE_LICENSE, a.license_bit = UINT32_C(1) << 31);
    EXPECT(ZHP_REFUSE_MEDIA_TYPE, a.media_bit = UINT32_C(1) << 31);
    p.allowed_license_mask = ZHP_LICENSE_MIT;
    EXPECT(ZHP_REFUSE_LICENSE, (void)0);
    p = fresh_policy();
    p.require_family_safe = false;
    EXPECT(ZHP_ADMIT, a.rating = ZHP_RATING_MATURE);
}

static void test_invalid(void)
{
    struct zhp_policy p = fresh_policy();
    CHECK(zhp_evaluate_asset(&p, NULL), ZHP_REFUSE_INVALID);
    CHECK(zhp_evaluate_asset(NULL, NULL), ZHP_REFUSE_INVALID);
    EXPECT(ZHP_REFUSE_INVALID, memset(a.asset_root, 0, ZHP_ID_BYTES));
    EXPECT(ZHP_REFUSE_INVALID, memset(a.uploader_id, 0, ZHP_ID_BYTES));
    EXPECT(ZHP_REFUSE_INVALID, a.license_bit = 0);
    EXPECT(ZHP_REFUSE_INVALID, a.media_bit = 0);
    EXPECT(ZHP_REFUSE_INVALID,
           a.license_bit = ZHP_LICENSE_MIT | ZHP_LICENSE_CC0);
    EXPECT(ZHP_REFUSE_INVALID,
           a.media_bit = ZHP_MEDIA_PNG_TEX | ZHP_MEDIA_EXECUTABLE);
    EXPECT(ZHP_REFUSE_INVALID, a.bytes = 0);
    EXPECT(ZHP_REFUSE_INVALID, a.rating = (enum zhp_rating)4);
    EXPECT(ZHP_REFUSE_INVALID, a.attestor_count = ZHP_MAX_ATTESTORS + 1);
    EXPECT(ZHP_REFUSE_INVALID, a.attestor_ids = NULL);
    p.trusted_count = ZHP_MAX_ATTESTORS + 1;
    EXPECT(ZHP_REFUSE_INVALID, (void)0);
}

static void test_quorum(void)
{
    struct zhp_policy p = fresh_policy();
    EXPECT(ZHP_REFUSE_INSUFFICIENT_ATTESTORS, a.attestor_ids = twice);
    EXPECT(ZHP_REFUSE_INSUFFICIENT_ATTESTORS, a.attestor_ids = mixed);
    EXPECT(ZHP_REFUSE_INSUFFICIENT_ATTESTORS, a.attestor_count = 1);
    EXPECT(ZHP_ADMIT, a.attestor_ids = padded; a.attestor_count = 3);
    CHECK(zhp_trust_attestor(&p, pair[0]), ZHP_OK);
    CHECK(p.trusted_count, 2);
    CHECK(zhp_trust_attestor(&p, zero_id), ZHP_ERR_INVALID);
    CHECK(zhp_trust_attestor(&p, NULL), ZHP_ERR_INVALID);
    for (uint8_t i = 3; i <= ZHP_MAX_ATTESTORS; ++i) {
        uint8_t id[ZHP_ID_BYTES] = {i};
        CHECK(zhp_trust_attestor(&p, id), ZHP_OK);
    }
    uint8_t extra[ZHP_ID_BYTES] = {200};
    CHECK(zhp_trust_attestor(&p, extra), ZHP_ERR_FULL);
    p.min_safety_attestors = 3;
    EXPECT(ZHP_REFUSE_INSUFFICIENT_ATTESTORS, (void)0);
}

static void test_credit(void)
{
    struct zhp_policy p = fresh_policy();
    EXPECT(ZHP_REFUSE_NO_CODE_CREDIT, a.uploader_credit_bytes = 0);
    EXPECT(ZHP_ADMIT, a.uploader_used_bytes = 4000);
    EXPECT(ZHP_REFUSE_QUOTA_EXCEEDED, a.uploader_used_bytes = 4001);
    EXPECT(ZHP_REFUSE_QUOTA_EXCEEDED, a.uploader_used_bytes = 5001);
    EXPECT(ZHP_REFUSE_QUOTA_EXCEEDED, a.uploader_used_bytes = UINT64_MAX);
    EXPECT(ZHP_ADMIT, a.uploader_credit_bytes = UINT64_MAX;
           a.uploader_used_bytes = UINT64_MAX - a.bytes);
    EXPECT(ZHP_REFUSE_QUOTA_EXCEEDED, a.uploader_credit_bytes = UINT64_MAX;
           a.uploader_used_bytes = UINT64_MAX - a.bytes + 1);
    p.require_code_credit = false;
    EXPECT(ZHP_ADMIT, a.uploader_credit_bytes = 0);
    EXPECT(ZHP_REFUSE_QUOTA_EXCEEDED, a.uploader_credit_bytes = 0;
           a.uploader_used_bytes = UINT64_MAX);
    EXPECT(ZHP_REFUSE_QUOTA_EXCEEDED, a.uploader_used_bytes = 4001);
}

static void test_revocation(void)
{
    struct zhp_policy p = fresh_policy();
    struct zhp_submission a = good_asset();
    struct zhp_eviction e;
    CHECK(zhp_is_revoked(&p, a.asset_root, a.uploader_id), false);
    CHECK(zhp_is_revoked(&p, a.asset_root, zero_id), true);
    CHECK(zhp_revoke_root(&p, a.asset_root, NULL, &e), ZHP_OK);
    CHECK(e.evict, true);
    CHECK(e.uploader_suspended, false);
    CHECK(memcmp(e.root, a.asset_root, ZHP_ID_BYTES), 0);
    CHECK(zhp_revoke_root(&p, e.root, NULL, &e), ZHP_OK);
    CHECK(zhp_is_revoked(&p, a.asset_root, NULL), true);
    EXPECT(ZHP_REFUSE_REVOKED, (void)0);
    EXPECT(ZHP_ADMIT, a.asset_root[0] = 5);
    CHECK(zhp_revoke_root(&p, a.asset_root, a.uploader_id, &e), ZHP_OK);
    CHECK(e.uploader_suspended, true);
    CHECK(p.revoked_count, 1);
    CHECK(p.suspended_count, 1);
    /* A suspended uploader cannot host a different, clean asset. */
    EXPECT(ZHP_REFUSE_REVOKED, a.asset_root[0] = 5);
    EXPECT(ZHP_ADMIT, a.asset_root[0] = 5; a.uploader_id[0] = 6);
    CHECK(zhp_suspend_uploader(&p, a.uploader_id), ZHP_OK);
    CHECK(p.suspended_count, 1);
    CHECK(zhp_revoke_root(&p, zero_id, NULL, &e), ZHP_ERR_INVALID);
    CHECK(e.uploader_suspended, false);
    CHECK(memcmp(e.root, zero_id, ZHP_ID_BYTES), 0);
    CHECK(e.evict, false);
    CHECK(zhp_revoke_root(&p, a.asset_root, zero_id, NULL), ZHP_ERR_INVALID);
    CHECK(zhp_suspend_uploader(&p, zero_id), ZHP_ERR_INVALID);
    CHECK(zhp_is_revoked(NULL, a.asset_root, NULL), true);
    CHECK(zhp_is_revoked(&p, NULL, NULL), true);
}

static void test_full_tables(void)
{
    struct zhp_policy p = fresh_policy();
    struct zhp_eviction e;
    for (unsigned i = 0; i < ZHP_MAX_REVOKED; ++i) {
        uint8_t id[ZHP_ID_BYTES] = {(uint8_t)(i + 10), 1};
        CHECK(zhp_revoke_root(&p, id, NULL, NULL), ZHP_OK);
    }
    uint8_t late[ZHP_ID_BYTES] = {7, 7};
    uint8_t who[ZHP_ID_BYTES] = {4};
    CHECK(zhp_revoke_root(&p, late, who, &e), ZHP_ERR_FULL);
    CHECK(e.evict, false);
    CHECK(e.uploader_suspended, false);
    CHECK(p.suspended_count, 0);
    CHECK(zhp_is_revoked(&p, late, who), false);
    /* The uploader half remains available on its own. */
    CHECK(zhp_suspend_uploader(&p, who), ZHP_OK);
    EXPECT(ZHP_REFUSE_REVOKED, (void)0);

    p = fresh_policy();
    for (unsigned i = 0; i < ZHP_MAX_SUSPENDED; ++i) {
        uint8_t id[ZHP_ID_BYTES] = {(uint8_t)(i + 10), 2};
        CHECK(zhp_suspend_uploader(&p, id), ZHP_OK);
    }
    CHECK(zhp_suspend_uploader(&p, who), ZHP_ERR_FULL);
    CHECK(zhp_revoke_root(&p, late, who, &e), ZHP_ERR_FULL);
    CHECK(e.evict, false);
    CHECK(e.uploader_suspended, false);
    CHECK(p.revoked_count, 0);
    CHECK(zhp_is_revoked(&p, late, who), false);
    /* The root half remains available on its own. */
    CHECK(zhp_revoke_root(&p, late, NULL, &e), ZHP_OK);
    CHECK(zhp_is_revoked(&p, late, NULL), true);
}

static void test_names(void)
{
    CHECK(strcmp(zhp_decision_name(ZHP_ADMIT), "ADMIT"), 0);
    CHECK(strcmp(zhp_decision_name(ZHP_REFUSE_QUOTA_EXCEEDED),
                 "REFUSE_QUOTA_EXCEEDED"), 0);
    CHECK(strcmp(zhp_decision_name((enum zhp_decision)99),
                 "REFUSE_INVALID"), 0);
}

int main(void)
{
    test_defaults();
    test_content();
    test_invalid();
    test_quorum();
    test_credit();
    test_revocation();
    test_full_tables();
    test_names();
    if (failures != 0)
        return 1;
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
