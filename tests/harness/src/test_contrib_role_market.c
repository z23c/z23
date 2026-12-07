/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Prove role admission, Sybil-resistant quorum, and the 5% canary. */
#include "test/test_core.h"
#include "command/native_contrib_role_market.h"

#include <string.h>

static const char k_author[] =
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
static const char k_v1[] =
    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
static const char k_v2[] =
    "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
static const char k_v3[] =
    "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";
static const char k_rev[] =
    "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
static const char k_base[] = "0123456789abcdef0123456789abcdef01234567";
static const char k_diff[] =
    "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
static const char k_group[] = "role_market_bundle";
static const char k_p1[] = "192.0.2.0/24";
static const char k_p2[] = "198.51.100.0/24";
static const char k_p3[] = "2001:db8:1::/48";

static void t_copy(char *dst, size_t cap, const char *src)
{
    size_t i = 0;
    if (!dst || cap == 0)
        return;
    if (!src) {
        dst[0] = '\0';
        return;
    }
    while (src[i] != '\0' && i + 1 < cap) {
        dst[i] = src[i];
        i++;
    }
    dst[i] = '\0';
}

static struct zcl_rm_host_caps t_caps(enum zcl_rm_ai_tier tier, uint32_t ram,
                                      bool c23, bool win, bool sand,
                                      bool offload)
{
    struct zcl_rm_host_caps c;
    memset(&c, 0, sizeof c);
    c.ai_tier = tier;
    c.free_ram_mb = ram;
    c.has_c23_toolchain = c23;
    c.has_win32_toolchain = win;
    c.has_os_sandbox = sand;
    c.patch_only_offload = offload;
    return c;
}

static void t_verify(struct zcl_rm_verify_receipt *v, const char *pk,
                     const char *prefix, uint32_t role, int exit_code)
{
    memset(v, 0, sizeof *v);
    t_copy(v->verifier_pubkey, sizeof v->verifier_pubkey, pk);
    t_copy(v->net_prefix, sizeof v->net_prefix, prefix);
    t_copy(v->base_commit_oid, sizeof v->base_commit_oid, k_base);
    t_copy(v->diff_sha3_hex, sizeof v->diff_sha3_hex, k_diff);
    t_copy(v->test_group, sizeof v->test_group, k_group);
    v->role_bit = role;
    v->exit_code = exit_code;
}

static void t_review(struct zcl_rm_review_receipt *r, const char *pk,
                     const char *family, bool approved)
{
    memset(r, 0, sizeof *r);
    t_copy(r->reviewer_pubkey, sizeof r->reviewer_pubkey, pk);
    t_copy(r->driver_family, sizeof r->driver_family, family);
    t_copy(r->diff_sha3_hex, sizeof r->diff_sha3_hex, k_diff);
    r->approved = approved;
}

static bool t_eval(const struct zcl_rm_verify_receipt *vs, size_t nv,
                   const struct zcl_rm_review_receipt *rs, size_t nr,
                   bool win, struct zcl_rm_quorum_eval *out)
{
    return zcl_rm_evaluate_quorum(k_author, "grok", k_base, k_diff, k_group,
                                  win, vs, nv, rs, nr, out);
}

static int t_roles(void)
{
    int failures = 0;
    struct zcl_rm_host_caps c;
    uint32_t fast = ZCL_RM_ROLE_TRIAGE | ZCL_RM_ROLE_BRIEF_ENRICH
        | ZCL_RM_ROLE_FIRST_PASS_REVIEW | ZCL_RM_ROLE_PATCH_MICRO;
    uint32_t frontier_small = ZCL_RM_ROLE_PATCH_S | ZCL_RM_ROLE_PATCH_M
        | ZCL_RM_ROLE_FIRST_PASS_REVIEW;
    uint32_t frontier_full = frontier_small | ZCL_RM_ROLE_PATCH_L
        | ZCL_RM_ROLE_PERF_BENCH;
    TEST_CASE("six role profiles and the closed edges") {
        ASSERT_EQ(zcl_rm_admitted_roles(NULL), 0u);
        c = t_caps(ZCL_RM_AI_NONE, 4096u, true, false, false, false);
        ASSERT_EQ(zcl_rm_admitted_roles(&c), ZCL_RM_ROLE_FUZZ_SHARD);
        c = t_caps(ZCL_RM_AI_NONE, 8192u, true, true, false, false);
        ASSERT_EQ(zcl_rm_admitted_roles(&c), ZCL_RM_ROLE_FUZZ_SHARD);
        c = t_caps(ZCL_RM_AI_NONE, 16384u, true, true, true, false);
        ASSERT_EQ(zcl_rm_admitted_roles(&c),
                  ZCL_RM_ROLE_VERIFY_ONLY | ZCL_RM_ROLE_BUILD_VERIFY
                      | ZCL_RM_ROLE_FUZZ_SHARD);
        c = t_caps(ZCL_RM_AI_NONE, 4096u, true, false, true, false);
        ASSERT_EQ(zcl_rm_admitted_roles(&c),
                  ZCL_RM_ROLE_VERIFY_ONLY | ZCL_RM_ROLE_FUZZ_SHARD);
        c = t_caps(ZCL_RM_AI_NONE, 4095u, true, true, true, false);
        ASSERT_EQ(zcl_rm_admitted_roles(&c), 0u);
        c = t_caps(ZCL_RM_AI_NONE, 8192u, false, true, true, false);
        ASSERT_EQ(zcl_rm_admitted_roles(&c), 0u);
        c = t_caps(ZCL_RM_AI_FAST_LOCAL, 512u, false, false, false, true);
        ASSERT_EQ(zcl_rm_admitted_roles(&c), fast);
        c = t_caps(ZCL_RM_AI_FAST_LOCAL, 8192u, true, true, true, false);
        ASSERT_EQ(zcl_rm_admitted_roles(&c),
                  fast | ZCL_RM_ROLE_VERIFY_ONLY | ZCL_RM_ROLE_FUZZ_SHARD);
        c = t_caps(ZCL_RM_AI_FAST_LOCAL, 8192u, true, true, true, true);
        ASSERT_EQ(zcl_rm_admitted_roles(&c), fast);
        c = t_caps(ZCL_RM_AI_FRONTIER, 32768u, true, true, true, true);
        ASSERT_EQ(zcl_rm_admitted_roles(&c), frontier_small);
        c = t_caps(ZCL_RM_AI_FRONTIER, 8191u, true, true, true, false);
        ASSERT_EQ(zcl_rm_admitted_roles(&c), frontier_small);
        c = t_caps(ZCL_RM_AI_FRONTIER, 8192u, false, true, true, false);
        ASSERT_EQ(zcl_rm_admitted_roles(&c), frontier_small);
        c = t_caps(ZCL_RM_AI_FRONTIER, 8192u, true, false, true, false);
        ASSERT_EQ(zcl_rm_admitted_roles(&c), frontier_full);
        c = t_caps(ZCL_RM_AI_FRONTIER, 16384u, true, true, false, false);
        ASSERT_EQ(zcl_rm_admitted_roles(&c), frontier_full);
        c = t_caps(ZCL_RM_AI_FRONTIER, 16384u, true, true, true, false);
        ASSERT_EQ(zcl_rm_admitted_roles(&c),
                  frontier_full | ZCL_RM_ROLE_BUILD_VERIFY);
        c = t_caps((enum zcl_rm_ai_tier)9, 16384u, true, true, true, false);
        ASSERT_EQ(zcl_rm_admitted_roles(&c), 0u);
    } TEST_END
    return failures;
}

static int t_ready(void)
{
    int failures = 0;
    struct zcl_rm_verify_receipt vs[2];
    struct zcl_rm_review_receipt rv;
    struct zcl_rm_quorum_eval ev;
    TEST_CASE("two prefixes and one outside review are ready") {
        t_verify(&vs[0], k_v1, k_p1, ZCL_RM_ROLE_VERIFY_ONLY, 0);
        t_verify(&vs[1], k_v2, k_p2, ZCL_RM_ROLE_VERIFY_ONLY, 0);
        t_review(&rv, k_rev, "hydrogen", true);
        ASSERT(t_eval(vs, 2, &rv, 1, false, &ev));
        ASSERT_EQ(ev.stage, ZCL_RM_STAGE_READY_TO_LAND);
        ASSERT_EQ(ev.valid_cpu_pass_count, 2u);
        ASSERT_EQ(ev.valid_build_pass_count, 0u);
        ASSERT(ev.has_non_author_review_approve);
        ASSERT(ev.distinct_model_family);
    } TEST_END
    return failures;
}

static int t_sybil(void)
{
    int failures = 0;
    struct zcl_rm_verify_receipt vs[2];
    struct zcl_rm_review_receipt rv;
    struct zcl_rm_quorum_eval ev;
    TEST_CASE("same prefix or same key counts once") {
        t_verify(&vs[0], k_v1, k_p1, ZCL_RM_ROLE_VERIFY_ONLY, 0);
        t_verify(&vs[1], k_v2, k_p1, ZCL_RM_ROLE_VERIFY_ONLY, 0);
        t_review(&rv, k_rev, "hydrogen", true);
        ASSERT(t_eval(vs, 2, &rv, 1, false, &ev));
        ASSERT_EQ(ev.valid_cpu_pass_count, 1u);
        ASSERT(ev.stage != ZCL_RM_STAGE_READY_TO_LAND);
        ASSERT_EQ(ev.stage, ZCL_RM_STAGE_HARVESTED);
        t_verify(&vs[1], k_v1, k_p2, ZCL_RM_ROLE_VERIFY_ONLY, 0);
        ASSERT(t_eval(vs, 2, &rv, 1, false, &ev));
        ASSERT_EQ(ev.valid_cpu_pass_count, 1u);
        ASSERT_EQ(ev.stage, ZCL_RM_STAGE_HARVESTED);
    } TEST_END
    return failures;
}

static int t_self_and_quarantine(void)
{
    int failures = 0;
    struct zcl_rm_verify_receipt vs[3];
    struct zcl_rm_review_receipt rs[2];
    struct zcl_rm_quorum_eval ev;
    TEST_CASE("self and quarantined receipts are ignored") {
        t_verify(&vs[0], k_author, k_p1, ZCL_RM_ROLE_VERIFY_ONLY, 0);
        t_verify(&vs[1], k_v1, k_p2, ZCL_RM_ROLE_VERIFY_ONLY, 0);
        t_review(&rs[0], k_author, "grok", true);
        ASSERT(t_eval(vs, 2, rs, 1, false, &ev));
        ASSERT_EQ(ev.valid_cpu_pass_count, 1u);
        ASSERT(!ev.has_non_author_review_approve);
        ASSERT_EQ(ev.stage, ZCL_RM_STAGE_HARVESTED);
        t_verify(&vs[0], k_v2, k_p1, ZCL_RM_ROLE_VERIFY_ONLY, 0);
        vs[0].verifier_quarantined = true;
        t_verify(&vs[2], k_v3, k_p3, ZCL_RM_ROLE_VERIFY_ONLY, 1);
        vs[2].verifier_quarantined = true;
        t_review(&rs[0], k_rev, "hydrogen", true);
        ASSERT(t_eval(vs, 3, rs, 1, false, &ev));
        ASSERT_EQ(ev.valid_cpu_pass_count, 1u);
        ASSERT_EQ(ev.stage, ZCL_RM_STAGE_HARVESTED);
        t_verify(&vs[0], k_v2, k_p1, ZCL_RM_ROLE_VERIFY_ONLY, 0);
        ASSERT(t_eval(vs, 2, rs, 1, false, &ev));
        ASSERT_EQ(ev.stage, ZCL_RM_STAGE_READY_TO_LAND);
        ASSERT_EQ(ev.valid_cpu_pass_count, 2u);
    } TEST_END
    return failures;
}

static int t_win32(void)
{
    int failures = 0;
    struct zcl_rm_verify_receipt vs[3];
    struct zcl_rm_review_receipt rv;
    struct zcl_rm_quorum_eval ev;
    TEST_CASE("win32 waits for a distinct build pass") {
        t_verify(&vs[0], k_v1, k_p1, ZCL_RM_ROLE_VERIFY_ONLY, 0);
        t_verify(&vs[1], k_v2, k_p2, ZCL_RM_ROLE_VERIFY_ONLY, 0);
        t_review(&rv, k_rev, "glm", true);
        ASSERT(t_eval(vs, 2, &rv, 1, true, &ev));
        ASSERT_EQ(ev.stage, ZCL_RM_STAGE_FIRST_PASS_REVIEWED);
        ASSERT_EQ(ev.valid_build_pass_count, 0u);
        ASSERT(t_eval(vs, 2, NULL, 0, true, &ev));
        ASSERT_EQ(ev.stage, ZCL_RM_STAGE_CPU_VERIFIED);
        t_verify(&vs[2], k_v3, k_p3, ZCL_RM_ROLE_BUILD_VERIFY, 0);
        ASSERT(t_eval(vs, 3, &rv, 1, true, &ev));
        ASSERT_EQ(ev.valid_build_pass_count, 1u);
        ASSERT_EQ(ev.stage, ZCL_RM_STAGE_READY_TO_LAND);
    } TEST_END
    return failures;
}

static int t_reject(void)
{
    int failures = 0;
    struct zcl_rm_verify_receipt vs[3];
    struct zcl_rm_review_receipt rs[2];
    struct zcl_rm_quorum_eval ev;
    TEST_CASE("a real fail rejects and a mismatch does not") {
        t_verify(&vs[0], k_v1, k_p1, ZCL_RM_ROLE_VERIFY_ONLY, 0);
        t_verify(&vs[1], k_v2, k_p2, ZCL_RM_ROLE_VERIFY_ONLY, 0);
        t_verify(&vs[2], k_v3, k_p3, ZCL_RM_ROLE_VERIFY_ONLY, 1);
        t_review(&rs[0], k_rev, "ollama", true);
        ASSERT(t_eval(vs, 3, rs, 1, false, &ev));
        ASSERT_EQ(ev.stage, ZCL_RM_STAGE_REJECTED);
        ASSERT_EQ(ev.valid_cpu_pass_count, 2u);
        t_verify(&vs[2], k_v3, k_p3, ZCL_RM_ROLE_BUILD_VERIFY, 2);
        ASSERT(t_eval(vs, 3, rs, 1, false, &ev));
        ASSERT_EQ(ev.stage, ZCL_RM_STAGE_REJECTED);
        t_verify(&vs[2], k_v3, k_p3, ZCL_RM_ROLE_VERIFY_ONLY, 0);
        t_review(&rs[0], k_rev, "ollama", false);
        ASSERT(t_eval(vs, 3, rs, 1, false, &ev));
        ASSERT_EQ(ev.stage, ZCL_RM_STAGE_REJECTED);
        t_review(&rs[0], k_rev, "ollama", true);
        t_copy(vs[2].diff_sha3_hex, sizeof vs[2].diff_sha3_hex, k_author);
        vs[2].exit_code = 9;
        ASSERT(t_eval(vs, 3, rs, 1, false, &ev));
        ASSERT_EQ(ev.stage, ZCL_RM_STAGE_READY_TO_LAND);
        t_review(&rs[1], k_author, "grok", false);
        ASSERT(t_eval(vs, 2, rs, 2, false, &ev));
        ASSERT_EQ(ev.stage, ZCL_RM_STAGE_READY_TO_LAND);
        ASSERT(!t_eval(vs, 2, rs, 1, false, NULL));
        ASSERT(!zcl_rm_evaluate_quorum(NULL, "grok", k_base, k_diff, k_group,
                                       false, vs, 2, rs, 1, &ev));
        ASSERT_EQ(ev.stage, ZCL_RM_STAGE_REJECTED);
    } TEST_END
    return failures;
}

static int t_canary_dist(void)
{
    int failures = 0;
    int none = 0;
    int pass = 0;
    int fail = 0;
    int i;
    TEST_CASE("five percent canary over 400 dispatches") {
        for (i = 0; i < 400; i++) {
            enum zcl_rm_canary_kind k =
                zcl_rm_canary_schedule(k_v1, (uint64_t)i);
            if (k == ZCL_RM_CANARY_NONE)
                none++;
            else if (k == ZCL_RM_CANARY_KNOWN_PASS)
                pass++;
            else if (k == ZCL_RM_CANARY_SEEDED_FAIL)
                fail++;
        }
        ASSERT(pass > 0);
        ASSERT(fail > 0);
        ASSERT(pass + fail >= 8);
        ASSERT(pass + fail <= 40);
        ASSERT_EQ(none + pass + fail, 400);
        ASSERT_EQ(zcl_rm_canary_schedule(k_v1, 7u),
                  zcl_rm_canary_schedule(k_v1, 7u));
        ASSERT_EQ(zcl_rm_canary_schedule(NULL, 1u), ZCL_RM_CANARY_NONE);
        ASSERT_EQ(zcl_rm_canary_schedule("abc", 1u), ZCL_RM_CANARY_NONE);
    } TEST_END
    return failures;
}

static int t_find_seeded(const char *key)
{
    int i;
    for (i = 0; i < 400; i++) {
        bool q = false;
        enum zcl_rm_canary_kind k = zcl_rm_canary_schedule(key, (uint64_t)i);
        if (k != ZCL_RM_CANARY_SEEDED_FAIL)
            continue;
        if (!zcl_rm_canary_audit_result(k, 0, &q) || !q)
            return 0;
        q = true;
        if (!zcl_rm_canary_audit_result(k, 1, &q) || q)
            return 0;
        return 1;
    }
    return 0;
}

static int t_canary_audit(void)
{
    int failures = 0;
    bool q = false;
    TEST_CASE("spoofed seeded pass is quarantined") {
        ASSERT(zcl_rm_canary_audit_result(ZCL_RM_CANARY_SEEDED_FAIL, 0, &q));
        ASSERT(q);
        ASSERT(zcl_rm_canary_audit_result(ZCL_RM_CANARY_SEEDED_FAIL, 4, &q));
        ASSERT(!q);
        ASSERT(zcl_rm_canary_audit_result(ZCL_RM_CANARY_KNOWN_PASS, 1, &q));
        ASSERT(q);
        ASSERT(zcl_rm_canary_audit_result(ZCL_RM_CANARY_KNOWN_PASS, 0, &q));
        ASSERT(!q);
        ASSERT(zcl_rm_canary_audit_result(ZCL_RM_CANARY_NONE, 9, &q));
        ASSERT(!q);
        ASSERT(!zcl_rm_canary_audit_result((enum zcl_rm_canary_kind)9, 0, &q));
        ASSERT(q);
        ASSERT(!zcl_rm_canary_audit_result(ZCL_RM_CANARY_SEEDED_FAIL, 0, NULL));
        ASSERT(t_find_seeded(k_v1) == 1);
    } TEST_END
    return failures;
}

int test_contrib_role_market(void)
{
    int failures = 0;
    failures += t_roles();
    failures += t_ready();
    failures += t_sybil();
    failures += t_self_and_quarantine();
    failures += t_win32();
    failures += t_reject();
    failures += t_canary_dist();
    failures += t_canary_audit();
    return failures;
}
