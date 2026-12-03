/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0.
 * purpose: exercise empirical routing, quarantines, and canonical receipt bytes.
 */
#include "test/test_core.h"
#include "session/model_capability.h"
#include <limits.h>
#include <stdio.h>
#include <string.h>

static struct zcl_model_router_policy mc_policy(void)
{
    return (struct zcl_model_router_policy){2, 50, 0, 40, true};
}

static struct zcl_model_receipt mc_receipt(const char *family, const char *id,
    enum zcl_model_effort effort, enum zcl_model_task_class task,
    enum zcl_model_outcome outcome)
{
    struct zcl_model_receipt r = {0};
    snprintf(r.key.family, sizeof(r.key.family), "%s", family);
    snprintf(r.key.model_id, sizeof(r.key.model_id), "%s", id);
    r.key.effort = effort;
    r.key.task_class = task;
    r.key.loc_band = ZCL_MODEL_LOC_SMALL;
    r.outcome = outcome;
    r.elapsed_ms = 100;
    return r;
}

static int mc_quarantine(void)
{
    int failures = 0;
    TEST("model capability: two stalls quarantine and bounded probes") {
        struct zcl_model_table t;
        struct zcl_model_router_policy p = mc_policy();
        struct zcl_model_receipt r = mc_receipt("zai", "glm-5.4", ZCL_MODEL_EFFORT_HIGH, ZCL_MODEL_TASK_BUILD, ZCL_MODEL_OUTCOME_STALL);
        struct zcl_model_key out;
        bool explore;
        zcl_model_table_init(&t);
        ASSERT(zcl_model_table_record(&t, &p, &r));
        ASSERT(zcl_model_table_record(&t, &p, &r));
        ASSERT(t.profiles[0].quarantined);
        ASSERT_EQ(zcl_model_profile_score(&t.profiles[0], &p), INT32_MIN);
        ASSERT(!zcl_model_route_select(&t, &p, ZCL_MODEL_TASK_BUILD, ZCL_MODEL_LOC_SMALL, NULL, 0, &out, &explore));
        ASSERT(!zcl_model_table_clear_quarantine(&t, &r.key, 0));
        ASSERT(zcl_model_table_clear_quarantine(&t, &r.key, 1));
        r.outcome = ZCL_MODEL_OUTCOME_PASS;
        ASSERT(zcl_model_table_record(&t, &p, &r));
        ASSERT_EQ(t.profiles[0].probe_credits, 0);
        ASSERT(t.profiles[0].quarantined);
        ASSERT(zcl_model_table_clear_quarantine(&t, &r.key, 2));
        r.outcome = ZCL_MODEL_OUTCOME_STALL;
        ASSERT(zcl_model_table_record(&t, &p, &r));
        ASSERT(!t.profiles[0].quarantined);
        ASSERT_EQ(t.profiles[0].probe_credits, 1);
        ASSERT(zcl_model_table_record(&t, &p, &r));
        ASSERT(t.profiles[0].quarantined);
        PASS();
    } _test_next:;
    return failures;
}

static int mc_task_specific(void)
{
    int failures = 0;
    TEST("model capability: effort learns separately for HUNT and BUILD") {
        struct zcl_model_table t;
        struct zcl_model_router_policy p = mc_policy();
        struct zcl_model_receipt medium = mc_receipt("zai", "glm-5.4", ZCL_MODEL_EFFORT_MEDIUM, ZCL_MODEL_TASK_HUNT, ZCL_MODEL_OUTCOME_PASS);
        struct zcl_model_receipt high = medium;
        struct zcl_model_key out;
        bool explore;
        high.key.effort = ZCL_MODEL_EFFORT_HIGH;
        medium.key.loc_band = ZCL_MODEL_LOC_MEDIUM;
        high.key.loc_band = ZCL_MODEL_LOC_MEDIUM;
        medium.tp_findings = 10;
        high.tp_findings = 1;
        zcl_model_table_init(&t);
        ASSERT(zcl_model_table_record(&t, &p, &medium));
        ASSERT(zcl_model_table_record(&t, &p, &high));
        ASSERT(zcl_model_route_select(&t, &p, ZCL_MODEL_TASK_HUNT, ZCL_MODEL_LOC_MEDIUM, NULL, 3, &out, &explore));
        ASSERT_EQ(out.effort, ZCL_MODEL_EFFORT_MEDIUM);
        medium = mc_receipt("zai", "glm-5.4", ZCL_MODEL_EFFORT_HIGH, ZCL_MODEL_TASK_BUILD, ZCL_MODEL_OUTCOME_PASS);
        high = mc_receipt("openai", "gpt-6.1-sol", ZCL_MODEL_EFFORT_LOW, ZCL_MODEL_TASK_BUILD, ZCL_MODEL_OUTCOME_PASS);
        medium.outcome = ZCL_MODEL_OUTCOME_FAIL;
        ASSERT(zcl_model_table_record(&t, &p, &medium));
        ASSERT(zcl_model_table_record(&t, &p, &high));
        ASSERT(zcl_model_route_select(&t, &p, ZCL_MODEL_TASK_BUILD, ZCL_MODEL_LOC_SMALL, NULL, 3, &out, &explore));
        ASSERT_EQ(out.effort, ZCL_MODEL_EFFORT_LOW);
        ASSERT(!explore);
        ASSERT(zcl_model_route_select(&t, &p, ZCL_MODEL_TASK_BUILD, ZCL_MODEL_LOC_SMALL, "zai", 4, &out, &explore));
        ASSERT_EQ(out.effort, ZCL_MODEL_EFFORT_LOW);
        ASSERT(!explore);
        PASS();
    } _test_next:;
    return failures;
}

static int mc_cross_family(void)
{
    int failures = 0;
    TEST("model capability: strict cross-family audit and pair evidence") {
        struct zcl_model_table t;
        struct zcl_model_router_policy p = mc_policy();
        struct zcl_model_receipt a = mc_receipt("openai", "gpt-6.1-sol", ZCL_MODEL_EFFORT_LOW, ZCL_MODEL_TASK_AUDIT, ZCL_MODEL_OUTCOME_PASS);
        struct zcl_model_receipt b = mc_receipt("xai", "grok-4.7", ZCL_MODEL_EFFORT_MEDIUM, ZCL_MODEL_TASK_AUDIT, ZCL_MODEL_OUTCOME_PASS);
        struct zcl_model_key out;
        bool explore;
        zcl_model_table_init(&t);
        ASSERT(zcl_model_table_record(&t, &p, &a));
        ASSERT(!zcl_model_route_select(&t, &p, ZCL_MODEL_TASK_AUDIT, ZCL_MODEL_LOC_SMALL, "openai", 0, &out, &explore));
        snprintf(b.target_family, sizeof(b.target_family), "openai");
        b.tp_findings = 2;
        ASSERT(zcl_model_table_record(&t, &p, &b));
        ASSERT_EQ(t.pair_count, 1);
        ASSERT_EQ(t.pairs[0].catches, 2);
        ASSERT(zcl_model_route_select(&t, &p, ZCL_MODEL_TASK_AUDIT, ZCL_MODEL_LOC_SMALL, "openai", 0, &out, &explore));
        ASSERT_STR_EQ(out.family, "xai");
        ASSERT(!zcl_model_route_select(&t, &p, ZCL_MODEL_TASK_AUDIT, ZCL_MODEL_LOC_SMALL, NULL, 0, &out, &explore));
        PASS();
    } _test_next:;
    return failures;
}

static int mc_explore(void)
{
    int failures = 0;
    TEST("model capability: exploration is explicit and deterministic") {
        struct zcl_model_table t;
        struct zcl_model_router_policy p = mc_policy();
        struct zcl_model_receipt a = mc_receipt("openai", "gpt-6.1-sol", ZCL_MODEL_EFFORT_LOW, ZCL_MODEL_TASK_BUILD, ZCL_MODEL_OUTCOME_PASS);
        struct zcl_model_receipt b = mc_receipt("xai", "grok-4.7", ZCL_MODEL_EFFORT_MEDIUM, ZCL_MODEL_TASK_BUILD, ZCL_MODEL_OUTCOME_FAIL);
        struct zcl_model_key x, y;
        bool ex, ey;
        zcl_model_table_init(&t);
        ASSERT(zcl_model_table_record(&t, &p, &a));
        ASSERT(zcl_model_table_record(&t, &p, &a));
        ASSERT(zcl_model_table_record(&t, &p, &b));
        p.explore_min_runs = 2;
        ASSERT(zcl_model_route_select(&t, &p, ZCL_MODEL_TASK_BUILD, ZCL_MODEL_LOC_SMALL, NULL, 4, &x, &ex));
        ASSERT(zcl_model_route_select(&t, &p, ZCL_MODEL_TASK_BUILD, ZCL_MODEL_LOC_SMALL, NULL, 4, &y, &ey));
        ASSERT(ex && ey);
        ASSERT_STR_EQ(x.family, "xai");
        ASSERT_EQ(memcmp(&x, &y, sizeof(x)), 0);
        PASS();
    } _test_next:;
    return failures;
}

static int mc_codec(void)
{
    int failures = 0;
    TEST("model capability: canonical codec rejects malformed and trailing bytes") {
        struct zcl_model_table t;
        struct zcl_model_router_policy p = mc_policy();
        struct zcl_model_receipt r = mc_receipt("zai", "glm-5.4", ZCL_MODEL_EFFORT_HIGH, ZCL_MODEL_TASK_REPRO, ZCL_MODEL_OUTCOME_PASS);
        struct zcl_model_profile decoded;
        uint8_t wire[128], again[128];
        size_t n = 0, m = 0;
        zcl_model_table_init(&t);
        ASSERT(zcl_model_table_record(&t, &p, &r));
        ASSERT(zcl_model_profile_encode(&t.profiles[0], wire, sizeof(wire), &n));
        ASSERT(zcl_model_profile_decode(&decoded, wire, n));
        ASSERT(zcl_model_profile_encode(&decoded, again, sizeof(again), &m));
        ASSERT_EQ(n, m);
        ASSERT_EQ(memcmp(wire, again, n), 0);
        ASSERT(!zcl_model_profile_decode(&decoded, wire, n + 1));
        ASSERT(!zcl_model_profile_decode(&decoded, wire, n - 1));
        ASSERT(!zcl_model_profile_encode(&t.profiles[0], again, n - 1, &m));
        wire[92] = 2;
        ASSERT(!zcl_model_profile_decode(&decoded, wire, n));
        wire[92] = 0;
        wire[1] = 0x80;
        ASSERT(!zcl_model_profile_decode(&decoded, wire, n));
        PASS();
    } _test_next:;
    return failures;
}

static int mc_invalid(void)
{
    int failures = 0;
    TEST("model capability: invalid receipts are atomic and digest deterministic") {
        struct zcl_model_table t, before;
        struct zcl_model_router_policy p = mc_policy();
        struct zcl_model_receipt r = mc_receipt("zai", "glm-5.4", ZCL_MODEL_EFFORT_LOW, ZCL_MODEL_TASK_BUILD, ZCL_MODEL_OUTCOME_PASS);
        uint8_t a[32], b[32];
        zcl_model_table_init(&t);
        ASSERT(zcl_model_key_valid(&r.key));
        ASSERT(zcl_model_table_record(&t, &p, &r));
        before = t;
        ASSERT(zcl_model_table_digest(&t, a));
        ASSERT(zcl_model_table_digest(&t, b));
        ASSERT_EQ(memcmp(a, b, sizeof(a)), 0);
        r.key.family[0] = (char)0x80;
        ASSERT(!zcl_model_key_valid(&r.key));
        ASSERT(!zcl_model_table_record(&t, &p, &r));
        ASSERT_EQ(memcmp(&t, &before, sizeof(t)), 0);
        r = mc_receipt("zai", "glm-5.4", ZCL_MODEL_EFFORT_LOW, ZCL_MODEL_TASK_BUILD, ZCL_MODEL_OUTCOME_PASS);
        r.key.effort = (enum zcl_model_effort)99;
        ASSERT(!zcl_model_key_valid(&r.key));
        r.key.effort = ZCL_MODEL_EFFORT_LOW;
        memset(r.key.model_id, 65, sizeof(r.key.model_id));
        ASSERT(!zcl_model_key_valid(&r.key));
        r = mc_receipt("zai", "glm-5.4", ZCL_MODEL_EFFORT_LOW, ZCL_MODEL_TASK_BUILD, ZCL_MODEL_OUTCOME_PASS);
        r.outcome = (enum zcl_model_outcome)99;
        ASSERT(!zcl_model_table_record(&t, &p, &r));
        ASSERT_EQ(memcmp(&t, &before, sizeof(t)), 0);
        PASS();
    } _test_next:;
    return failures;
}

static int mc_full_table(void)
{
    int failures = 0;
    TEST("model capability: full profile table refuses atomically") {
        struct zcl_model_table t, before;
        struct zcl_model_router_policy p = mc_policy();
        struct zcl_model_receipt r = mc_receipt("zai", "glm-5.4", ZCL_MODEL_EFFORT_LOW, ZCL_MODEL_TASK_BUILD, ZCL_MODEL_OUTCOME_PASS);
        zcl_model_table_init(&t);
        for (size_t i = 0; i < ZCL_MODEL_MAX_PROFILES; ++i) {
            snprintf(r.key.model_id, sizeof(r.key.model_id), "model-%zu", i);
            ASSERT(zcl_model_table_record(&t, &p, &r));
        }
        ASSERT_EQ(t.profile_count, ZCL_MODEL_MAX_PROFILES);
        before = t;
        snprintf(r.key.model_id, sizeof(r.key.model_id), "overflow");
        ASSERT(!zcl_model_table_record(&t, &p, &r));
        ASSERT_EQ(memcmp(&t, &before, sizeof(t)), 0);
        PASS();
    } _test_next:;
    return failures;
}

static int mc_saturation(void)
{
    int failures = 0;
    TEST("model capability: counters saturate without wrapping") {
        struct zcl_model_table t;
        struct zcl_model_router_policy p = mc_policy();
        struct zcl_model_receipt r = mc_receipt("zai", "glm-5.4", ZCL_MODEL_EFFORT_LOW, ZCL_MODEL_TASK_BUILD, ZCL_MODEL_OUTCOME_PASS);
        zcl_model_table_init(&t);
        ASSERT(zcl_model_table_record(&t, &p, &r));
        t.profiles[0].runs = UINT32_MAX;
        t.profiles[0].passes = UINT32_MAX;
        t.profiles[0].tp_total = UINT32_MAX;
        r.tp_findings = 1;
        ASSERT(zcl_model_table_record(&t, &p, &r));
        ASSERT_EQ(t.profiles[0].runs, UINT32_MAX);
        ASSERT_EQ(t.profiles[0].passes, UINT32_MAX);
        ASSERT_EQ(t.profiles[0].tp_total, UINT32_MAX);
        PASS();
    } _test_next:;
    return failures;
}

static int mc_full_pairs(void)
{
    int failures = 0;
    TEST("model capability: full pair table refuses without profile mutation") {
        struct zcl_model_table t, before;
        struct zcl_model_router_policy p = mc_policy();
        struct zcl_model_receipt r = mc_receipt("xai", "grok-4.7", ZCL_MODEL_EFFORT_MEDIUM, ZCL_MODEL_TASK_AUDIT, ZCL_MODEL_OUTCOME_PASS);
        zcl_model_table_init(&t);
        for (size_t i = 0; i < ZCL_MODEL_MAX_PAIRS; ++i) {
            snprintf(r.target_family, sizeof(r.target_family), "author-%zu", i);
            ASSERT(zcl_model_table_record(&t, &p, &r));
        }
        before = t;
        snprintf(r.target_family, sizeof(r.target_family), "overflow");
        ASSERT(!zcl_model_table_record(&t, &p, &r));
        ASSERT_EQ(memcmp(&t, &before, sizeof(t)), 0);
        PASS();
    } _test_next:;
    return failures;
}

static int mc_digest_order(void)
{
    int failures = 0;
    TEST("model capability: digest independent of insertion order and padding") {
        struct zcl_model_table t, u;
        struct zcl_model_router_policy p = mc_policy();
        struct zcl_model_receipt a = mc_receipt("openai", "gpt-6.1-sol", ZCL_MODEL_EFFORT_LOW, ZCL_MODEL_TASK_BUILD, ZCL_MODEL_OUTCOME_PASS);
        struct zcl_model_receipt b = mc_receipt("xai", "grok-4.7", ZCL_MODEL_EFFORT_MEDIUM, ZCL_MODEL_TASK_BUILD, ZCL_MODEL_OUTCOME_PASS);
        uint8_t x[32], y[32];
        zcl_model_table_init(&t);
        zcl_model_table_init(&u);
        ASSERT(zcl_model_table_record(&t, &p, &a));
        ASSERT(zcl_model_table_record(&t, &p, &b));
        ASSERT(zcl_model_table_record(&u, &p, &b));
        ASSERT(zcl_model_table_record(&u, &p, &a));
        memset(u.profiles[1].key.family + 7, 65, sizeof(u.profiles[1].key.family) - 7);
        ASSERT(zcl_model_table_digest(&t, x));
        ASSERT(zcl_model_table_digest(&u, y));
        ASSERT_EQ(memcmp(x, y, sizeof(x)), 0);
        PASS();
    } _test_next:;
    return failures;
}

static int mc_pair_bonus(void)
{
    int failures = 0;
    TEST("model capability: target-specific pair evidence changes audit winner") {
        struct zcl_model_table t;
        struct zcl_model_router_policy p = mc_policy();
        struct zcl_model_receipt a = mc_receipt("openai", "gpt-6.1-sol", ZCL_MODEL_EFFORT_LOW, ZCL_MODEL_TASK_AUDIT, ZCL_MODEL_OUTCOME_PASS);
        struct zcl_model_receipt b = mc_receipt("xai", "grok-4.7", ZCL_MODEL_EFFORT_MEDIUM, ZCL_MODEL_TASK_AUDIT, ZCL_MODEL_OUTCOME_PASS);
        struct zcl_model_key out;
        bool explore;
        a.tp_findings = 2; b.tp_findings = 2;
        snprintf(a.target_family, sizeof(a.target_family), "other");
        snprintf(b.target_family, sizeof(b.target_family), "zai");
        zcl_model_table_init(&t);
        ASSERT(zcl_model_table_record(&t, &p, &a));
        ASSERT(zcl_model_table_record(&t, &p, &b));
        ASSERT(zcl_model_route_select(&t, &p, ZCL_MODEL_TASK_AUDIT, ZCL_MODEL_LOC_SMALL, "zai", 3, &out, &explore));
        ASSERT_STR_EQ(out.family, "xai");
        ASSERT(zcl_model_route_select(&t, &p, ZCL_MODEL_TASK_AUDIT, ZCL_MODEL_LOC_SMALL, "other", 3, &out, &explore));
        ASSERT_STR_EQ(out.family, "openai");
        PASS();
    } _test_next:;
    return failures;
}

static int mc_ties(void)
{
    int failures = 0;
    TEST("model capability: ties use model id then effort") {
        struct zcl_model_table t;
        struct zcl_model_router_policy p = mc_policy();
        struct zcl_model_receipt r = mc_receipt("zai", "z-model", ZCL_MODEL_EFFORT_HIGH, ZCL_MODEL_TASK_BUILD, ZCL_MODEL_OUTCOME_PASS);
        struct zcl_model_key out;
        bool explore;
        zcl_model_table_init(&t);
        ASSERT(zcl_model_table_record(&t, &p, &r));
        snprintf(r.key.model_id, sizeof(r.key.model_id), "a-model");
        ASSERT(zcl_model_table_record(&t, &p, &r));
        r.key.effort = ZCL_MODEL_EFFORT_LOW;
        ASSERT(zcl_model_table_record(&t, &p, &r));
        ASSERT(zcl_model_route_select(&t, &p, ZCL_MODEL_TASK_BUILD, ZCL_MODEL_LOC_SMALL, NULL, 3, &out, &explore));
        ASSERT_STR_EQ(out.model_id, "a-model");
        ASSERT_EQ(out.effort, ZCL_MODEL_EFFORT_LOW);
        PASS();
    } _test_next:;
    return failures;
}

static int mc_latency(void)
{
    int failures = 0;
    TEST("model capability: first nonstall and wide EWMA arithmetic") {
        struct zcl_model_table t;
        struct zcl_model_router_policy p = mc_policy();
        struct zcl_model_receipt r = mc_receipt("zai labs", "glm 5.4", ZCL_MODEL_EFFORT_LOW, ZCL_MODEL_TASK_BUILD, ZCL_MODEL_OUTCOME_STALL);
        zcl_model_table_init(&t);
        ASSERT(zcl_model_key_valid(&r.key));
        ASSERT(zcl_model_table_record(&t, &p, &r));
        ASSERT_EQ(t.profiles[0].ewma_ms, 0);
        r.outcome = ZCL_MODEL_OUTCOME_PASS;
        r.elapsed_ms = UINT32_MAX;
        ASSERT(zcl_model_table_record(&t, &p, &r));
        ASSERT_EQ(t.profiles[0].ewma_ms, UINT32_MAX);
        ASSERT(zcl_model_table_record(&t, &p, &r));
        ASSERT_EQ(t.profiles[0].ewma_ms, UINT32_MAX);
        PASS();
    } _test_next:;
    return failures;
}

static int mc_missing_author(void)
{
    int failures = 0;
    TEST("model capability: required audit refuses missing author without output mutation") {
        struct zcl_model_table t;
        struct zcl_model_router_policy p = mc_policy();
        struct zcl_model_receipt r = mc_receipt("xai", "grok-4.7", ZCL_MODEL_EFFORT_MEDIUM, ZCL_MODEL_TASK_AUDIT, ZCL_MODEL_OUTCOME_PASS);
        struct zcl_model_key out = r.key, before = out;
        bool explore = true;
        zcl_model_table_init(&t);
        ASSERT(zcl_model_table_record(&t, &p, &r));
        ASSERT(!zcl_model_route_select(&t, &p, ZCL_MODEL_TASK_AUDIT, ZCL_MODEL_LOC_SMALL, NULL, 0, &out, &explore));
        ASSERT_EQ(memcmp(&out, &before, sizeof(out)), 0);
        ASSERT(explore);
        explore = false;
        ASSERT(!zcl_model_route_select(&t, &p, ZCL_MODEL_TASK_AUDIT, ZCL_MODEL_LOC_SMALL, "", 0, &out, &explore));
        ASSERT_EQ(memcmp(&out, &before, sizeof(out)), 0);
        ASSERT(!explore);
        p.require_cross_family_audit = false;
        ASSERT(zcl_model_route_select(&t, &p, ZCL_MODEL_TASK_AUDIT, ZCL_MODEL_LOC_SMALL, NULL, 0, &out, &explore));
        PASS();
    } _test_next:;
    return failures;
}

static int mc_probe_priority(void)
{
    int failures = 0;
    TEST("model capability: recovery probes precede proven scores until receipts") {
        struct zcl_model_table t, before;
        struct zcl_model_router_policy p = mc_policy();
        struct zcl_model_receipt r = mc_receipt("zai", "z-probe", ZCL_MODEL_EFFORT_HIGH, ZCL_MODEL_TASK_BUILD, ZCL_MODEL_OUTCOME_STALL);
        struct zcl_model_receipt proven = mc_receipt("openai", "a-proven", ZCL_MODEL_EFFORT_LOW, ZCL_MODEL_TASK_BUILD, ZCL_MODEL_OUTCOME_PASS);
        struct zcl_model_key out;
        bool explore = false;
        zcl_model_table_init(&t);
        ASSERT(zcl_model_table_record(&t, &p, &r));
        ASSERT(zcl_model_table_record(&t, &p, &r));
        ASSERT(zcl_model_table_record(&t, &p, &proven));
        ASSERT(zcl_model_table_clear_quarantine(&t, &r.key, 2));
        ASSERT(zcl_model_profile_score(&t.profiles[1], &p) > zcl_model_profile_score(&t.profiles[0], &p));
        before = t;
        for (uint64_t seq = 0; seq < 8; ++seq) {
            explore = false;
            ASSERT(zcl_model_route_select(&t, &p, ZCL_MODEL_TASK_BUILD, ZCL_MODEL_LOC_SMALL, NULL, seq, &out, &explore));
            ASSERT_STR_EQ(out.model_id, "z-probe");
            ASSERT(explore);
        }
        ASSERT_EQ(memcmp(&t, &before, sizeof(t)), 0);
        /* Equal runs use key order; fewer runs take precedence over that key. */
        snprintf(r.key.model_id, sizeof(r.key.model_id), "b-probe");
        ASSERT(zcl_model_table_record(&t, &p, &r));
        ASSERT(zcl_model_table_record(&t, &p, &r));
        ASSERT(zcl_model_table_clear_quarantine(&t, &r.key, 2));
        ASSERT(zcl_model_route_select(&t, &p, ZCL_MODEL_TASK_BUILD, ZCL_MODEL_LOC_SMALL, NULL, 3, &out, &explore));
        ASSERT_STR_EQ(out.model_id, "b-probe");
        ASSERT(explore);
        r.outcome = ZCL_MODEL_OUTCOME_PASS;
        ASSERT(zcl_model_table_record(&t, &p, &r));
        ASSERT_EQ(t.profiles[2].probe_credits, 1);
        ASSERT(zcl_model_route_select(&t, &p, ZCL_MODEL_TASK_BUILD, ZCL_MODEL_LOC_SMALL, NULL, 3, &out, &explore));
        ASSERT_STR_EQ(out.model_id, "z-probe");
        ASSERT(explore);
        PASS();
    } _test_next:;
    return failures;
}

static int mc_zero_policy(void)
{
    int failures = 0;
    TEST("model capability: zero quarantine thresholds reject PASS without mutation") {
        struct zcl_model_table t, before;
        struct zcl_model_router_policy p = {0};
        struct zcl_model_receipt r = mc_receipt("zai", "glm-5.4", ZCL_MODEL_EFFORT_LOW, ZCL_MODEL_TASK_BUILD, ZCL_MODEL_OUTCOME_PASS);
        struct zcl_model_key out = r.key, saved = out;
        bool explore = true;
        zcl_model_table_init(&t);
        before = t;
        ASSERT(!zcl_model_table_record(&t, &p, &r));
        ASSERT_EQ(memcmp(&t, &before, sizeof(t)), 0);
        p = mc_policy();
        ASSERT(zcl_model_table_record(&t, &p, &r));
        ASSERT(!t.profiles[0].quarantined);
        before = t;
        p.stall_quarantine_min_runs = 0;
        ASSERT(!zcl_model_table_record(&t, &p, &r));
        ASSERT_EQ(memcmp(&t, &before, sizeof(t)), 0);
        ASSERT_EQ(zcl_model_profile_score(&t.profiles[0], &p), INT32_MIN);
        p = mc_policy();
        p.stall_quarantine_pct = 0;
        ASSERT(!zcl_model_table_record(&t, &p, &r));
        ASSERT_EQ(memcmp(&t, &before, sizeof(t)), 0);
        ASSERT(!zcl_model_route_select(&t, &p, ZCL_MODEL_TASK_BUILD, ZCL_MODEL_LOC_SMALL, NULL, 0, &out, &explore));
        ASSERT_EQ(memcmp(&out, &saved, sizeof(out)), 0);
        ASSERT(explore);
        PASS();
    } _test_next:;
    return failures;
}

int test_model_capability(void);
int test_model_capability(void)
{
    return mc_quarantine() + mc_task_specific() + mc_cross_family() +
        mc_explore() + mc_codec() + mc_invalid() + mc_full_table() + mc_saturation() + mc_full_pairs() + mc_digest_order() + mc_pair_bonus() + mc_ties() + mc_latency() +
        mc_missing_author() + mc_probe_priority() + mc_zero_policy();
}
