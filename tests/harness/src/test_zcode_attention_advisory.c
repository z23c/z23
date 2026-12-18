/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: Falsifiable checks for pure-integer advisory attention projection
 * (vcs_zcode_attention_advisory_project) and read-only story.attention leaf. */
#define _POSIX_C_SOURCE 200809L

#include "vcs/zcode_attention_advisory.h"

#include "base/hex.h"
#include "config/command_catalog.h"
#include "json/json.h"
#include "kernel/command_registry.h"
#include "test/test_core.h"
#include "vcs/vcs_object.h"

#include <dirent.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#define AA_CHECK(name_, expr_) do {                                        \
    if (expr_) {                                                           \
        printf("  zcode_attention_advisory: %s... OK\n", (name_));         \
    } else {                                                               \
        printf("  zcode_attention_advisory: %s... FAIL\n", (name_));       \
        failures++;                                                        \
    }                                                                      \
} while (0)

static void aa_root(uint8_t out[32], uint8_t tag)
{
    memset(out, tag, 32u);
}

static bool aa_all_zero(const void *buf, size_t len)
{
    const uint8_t *p = (const uint8_t *)buf;
    for (size_t i = 0; i < len; i++) {
        if (p[i] != 0u)
            return false;
    }
    return true;
}

static void aa_valid_focus(struct vcs_zcode_focus_v1 *focus)
{
    memset(focus, 0, sizeof(*focus));
    focus->schema_version = VCS_ZCODE_FOCUS_VERSION;
    focus->status = ZCL_ONTOLOGY_PROVED;
    focus->capabilities = VCS_ZCODE_TASK_CAP_SOURCE_READ |
                          VCS_ZCODE_TASK_CAP_CANDIDATE_WRITE;
    focus->max_changed_files = 8u;
    focus->max_patch_bytes = 65536u;
    focus->max_context_bytes = 128u * 1024u;
    focus->max_cpu_seconds = 120u;
    focus->max_memory_bytes = 32u * 1024u * 1024u;
    focus->max_output_bytes = 2u * 1024u * 1024u;
    aa_root(focus->task_root, 1u);
    aa_root(focus->goal_root, 20u);
    aa_root(focus->source_universe_root, 2u);
    aa_root(focus->context_root, 3u);
    aa_root(focus->story_graph_root, 4u);
    (void)vcs_zcode_focus_claim_set_root(NULL, 0u, focus->claim_set_root);
    aa_root(focus->required_evidence_root, 21u);
    aa_root(focus->authority_limits_root, 22u);
}

static void aa_valid_heuristic(struct vcs_zcode_heuristic_v1 *h, uint8_t tag)
{
    vcs_zcode_heuristic_init(h);
    h->evaluator_count = 2u;
    aa_root(h->task_root, 1u);
    aa_root(h->source_root, 2u);
    aa_root(h->agent_context_root, 3u);
    aa_root(h->ontology_context_root, 4u);
    aa_root(h->applicability_root, 5u);
    aa_root(h->observed_features_root, 6u);
    aa_root(h->proposed_rule_root, tag);
    aa_root(h->expected_effect_root, 8u);
    aa_root(h->proposal_input_root, 12u);
    aa_root(h->study_root, 13u);
    aa_root(h->preregistration_root, 14u);
    aa_root(h->provenance_root, 9u);
    aa_root(h->evaluator_roots[0], 5u);
    aa_root(h->evaluator_roots[1], 11u);
    h->requested_cpu_seconds = 60u;
    h->requested_processes = 2u;
    h->requested_memory_bytes = 16u * 1024u * 1024u;
    h->requested_context_bytes = 64u * 1024u;
    h->requested_output_bytes = 1024u * 1024u;
}

static void aa_valid_bid(struct vcs_zcode_attention_bid_v1 *bid,
                         const struct vcs_zcode_focus_v1 *focus,
                         const struct vcs_zcode_heuristic_v1 *h,
                         uint16_t user_val_bp, uint16_t blocker_bp,
                         uint64_t cost_milliunits)
{
    vcs_zcode_attention_bid_init(bid);
    bid->priority_class = VCS_ZCODE_ATTENTION_P1_USER_JOURNEY;
    (void)vcs_zcode_focus_root(focus, bid->focus_root);
    aa_root(bid->task_root, 1u);
    aa_root(bid->source_root, 2u);
    (void)vcs_zcode_heuristic_root(h, bid->heuristic_root);
    aa_root(bid->priority_policy_root, 31u);
    aa_root(bid->bid_evaluator_root, 5u);
    aa_root(bid->evidence_root, 32u);
    bid->expected_user_value_bp = user_val_bp;
    bid->information_gain_bp = 6000u;
    bid->blocker_relief_bp = blocker_bp;
    bid->reuse_potential_bp = 4000u;
    bid->evidence_strength_bp = 5000u;
    bid->risk_bp = 1500u;
    bid->overlap_bp = 1000u;
    bid->observed_metrics = VCS_ZCODE_ATTENTION_METRIC_REQUIRED;
    bid->expected_latency_us = 500000u;
    bid->expected_cost_milliunits = cost_milliunits;
}

static void aa_valid_forecast(struct vcs_zcode_forecast_v1 *fc,
                              const struct vcs_zcode_focus_v1 *focus,
                              const struct vcs_zcode_attention_bid_v1 *bid,
                              uint16_t prob_bp, uint8_t slot_tag)
{
    vcs_zcode_forecast_init(fc);
    fc->subject_kind = VCS_ZCODE_FORECAST_SUBJECT_CANDIDATE;
    fc->forecast_kind = VCS_ZCODE_FORECAST_BINARY_OUTCOME;
    fc->target_story_step = (uint8_t)(slot_tag % 7u);
    fc->prob_bp = prob_bp;
    fc->created_unix = 1700000000;
    fc->horizon_unix = 1700003600;
    aa_root(fc->subject_root, (uint8_t)(50u + slot_tag));
    (void)vcs_zcode_focus_root(focus, fc->focus_root);
    memcpy(fc->story_graph_root, focus->story_graph_root, 32u);
    (void)vcs_zcode_attention_bid_root(bid, fc->attention_bid_root);
    aa_root(fc->resolved_basis_root, 60u);
    snprintf(fc->predictor_id, sizeof(fc->predictor_id), "cal-slot-%u",
             (unsigned)slot_tag);
    (void)vcs_zcode_forecast_set_rationale(fc, "advisory axis forecast");
}

static void aa_build_input(struct vcs_zcode_attention_advisory_input_v1 *in,
                           size_t bid_index,
                           const struct vcs_zcode_focus_v1 *focus,
                           const struct vcs_zcode_attention_bid_v1 *bid,
                           uint16_t cpu_bp, uint16_t unblock_bp,
                           uint16_t cost_bp, uint16_t defect_bp,
                           uint32_t n_eff_bp, int32_t bss_bp)
{
    memset(in, 0, sizeof(*in));
    in->bid_index = bid_index;
    aa_valid_forecast(&in->forecasts[0], focus, bid, cpu_bp, 0u);
    aa_valid_forecast(&in->forecasts[1], focus, bid, unblock_bp, 1u);
    aa_valid_forecast(&in->forecasts[2], focus, bid, cost_bp, 2u);
    aa_valid_forecast(&in->forecasts[3], focus, bid, defect_bp, 3u);
    in->calibration.n_eff_bp = n_eff_bp;
    in->calibration.bss_bp = bss_bp;
}

static void aa_build_frontier_query(
    struct vcs_zcode_attention_frontier_query *query,
    const struct vcs_zcode_focus_v1 *focus,
    const struct vcs_zcode_attention_bid_v1 *bid)
{
    memset(query, 0, sizeof(*query));
    (void)vcs_zcode_focus_root(focus, query->focus_root);
    memcpy(query->task_root, focus->task_root, 32u);
    memcpy(query->source_root, focus->source_universe_root, 32u);
    memcpy(query->priority_policy_root, bid->priority_policy_root, 32u);
    memcpy(query->bid_evaluator_root, bid->bid_evaluator_root, 32u);
    query->priority_class = VCS_ZCODE_ATTENTION_PRIORITY_AUTO;
}

static int aa_test_check1_rank_and_sort(void)
{
    int failures = 0;
    struct vcs_zcode_focus_v1 focus;
    aa_valid_focus(&focus);

    /* Three Pareto-incomparable bids (different user_value vs cost tradeoff). */
    struct vcs_zcode_heuristic_v1 h[3];
    struct vcs_zcode_attention_bid_v1 b[3];
    aa_valid_heuristic(&h[0], 101u);
    aa_valid_heuristic(&h[1], 102u);
    aa_valid_heuristic(&h[2], 103u);
    aa_valid_bid(&b[0], &focus, &h[0], 8000u, 4000u, 300u);
    aa_valid_bid(&b[1], &focus, &h[1], 7000u, 6000u, 200u);
    aa_valid_bid(&b[2], &focus, &h[2], 6000u, 8000u, 100u);

    struct vcs_zcode_attention_frontier_query q;
    aa_build_frontier_query(&q, &focus, &b[0]);
    size_t fidx[8] = {0};
    struct vcs_zcode_attention_choice_report report;
    enum vcs_zcode_attention_error ferr = vcs_zcode_attention_frontier_choose(
        b, 3u, h, &q, fidx, 8u, &report);
    AA_CHECK("check1-frontier-choose-ok",
             ferr == VCS_ZCODE_ATTENTION_OK &&
                 report.frontier.returned_count == 3u);

    /* Bid 0: guided=(8000+4000+6000+6000)/4=6000, skill=5000 -> rank=3000
     * Bid 1: guided=(9000+6000+9000+8000)/4=8000, skill=7500 -> rank=6000
     * Bid 2: guided=(4000+8000+6000+6000)/4=6000, skill=5000 -> rank=3000 */
    struct vcs_zcode_attention_advisory_input_v1 in[3];
    aa_build_input(&in[0], 0u, &focus, &b[0], 8000u, 4000u, 6000u, 6000u,
                   20000u, 5000);
    aa_build_input(&in[1], 1u, &focus, &b[1], 9000u, 6000u, 9000u, 8000u,
                   30000u, 7500);
    aa_build_input(&in[2], 2u, &focus, &b[2], 4000u, 8000u, 6000u, 6000u,
                   20000u, 5000);

    struct vcs_zcode_attention_advisory_row_v1 out[8];
    size_t count = 99u;
    enum vcs_zcode_attention_advisory_error err =
        vcs_zcode_attention_advisory_project(&focus, b, h, 3u, fidx, 3u,
                                             in, 3u, out, 8u, &count);
    AA_CHECK("check1-project-ok",
             err == VCS_ZCODE_ATTENTION_ADVISORY_OK && count == 3u);
    AA_CHECK("check1-top-row-exact-rank",
             out[0].bid_index == 1u && out[0].guided_bp == 8000u &&
                 out[0].skill_bp == 7500u && out[0].rank_key == 6000u &&
                 out[0].advisory_only && !out[0].may_execute &&
                 !out[0].may_accept && !out[0].may_schedule);
    AA_CHECK("check1-tie-rows-rank-3000-lex-asc",
             out[1].rank_key == 3000u && out[2].rank_key == 3000u &&
                 memcmp(out[1].bid_root, out[2].bid_root, 32u) < 0);
    return failures;
}

struct aa_pair_fixture {
    struct vcs_zcode_focus_v1 focus;
    struct vcs_zcode_heuristic_v1 h[2];
    struct vcs_zcode_attention_bid_v1 b[2];
    size_t fidx[8];
    struct vcs_zcode_attention_advisory_input_v1 base_in;
};

static bool aa_init_pair_fixture(struct aa_pair_fixture *fx)
{
    memset(fx, 0, sizeof(*fx));
    aa_valid_focus(&fx->focus);
    aa_valid_heuristic(&fx->h[0], 111u);
    aa_valid_heuristic(&fx->h[1], 112u);
    /* Bid 0 dominates Bid 1 so Bid 1 is absent from frontier_indices. */
    aa_valid_bid(&fx->b[0], &fx->focus, &fx->h[0], 8000u, 5000u, 100u);
    aa_valid_bid(&fx->b[1], &fx->focus, &fx->h[1], 6000u, 4000u, 200u);

    struct vcs_zcode_attention_frontier_query q;
    aa_build_frontier_query(&q, &fx->focus, &fx->b[0]);
    struct vcs_zcode_attention_choice_report report;
    enum vcs_zcode_attention_error ferr = vcs_zcode_attention_frontier_choose(
        fx->b, 2u, fx->h, &q, fx->fidx, 8u, &report);
    aa_build_input(&fx->base_in, 0u, &fx->focus, &fx->b[0], 7000u, 5000u,
                   6000u, 6000u, 15000u, 4000);
    return ferr == VCS_ZCODE_ATTENTION_OK &&
        report.frontier.returned_count == 1u && fx->fidx[0] == 0u;
}

static bool aa_expect_rejected(
    const struct aa_pair_fixture *fx,
    const struct vcs_zcode_attention_bid_v1 *bids,
    const struct vcs_zcode_attention_advisory_input_v1 *in,
    enum vcs_zcode_attention_advisory_error want)
{
    struct vcs_zcode_attention_advisory_row_v1 out[8];
    memset(out, 0xCC, sizeof(out));
    size_t count = 5u;
    enum vcs_zcode_attention_advisory_error got =
        vcs_zcode_attention_advisory_project(&fx->focus, bids, fx->h, 2u,
                                             fx->fidx, 1u, in, 1u, out, 8u,
                                             &count);
    return got == want && count == 0u && aa_all_zero(out, sizeof(out));
}

static int aa_test_checks2_and_3_slot1_and_authority(void)
{
    int failures = 0;
    struct aa_pair_fixture fx;
    AA_CHECK("checks2-6-frontier-has-only-bid0", aa_init_pair_fixture(&fx));

    /* Check 2: Slot 1 prob_bp != blocker_relief_bp -> BINDING + 0 rows. */
    struct vcs_zcode_attention_advisory_input_v1 bad = fx.base_in;
    bad.forecasts[1].prob_bp = 5001u;
    AA_CHECK("check2-slot1-mismatch-binding",
             aa_expect_rejected(&fx, fx.b, &bad,
                                VCS_ZCODE_ATTENTION_ADVISORY_BINDING));

    /* Check 3: Non-advisory forecasts -> AUTHORITY + 0 rows. */
    const bool flags_matrix[4][4] = {
        {true, false, false, true},   /* may_schedule */
        {true, true, false, false},   /* may_execute */
        {true, false, true, false},   /* may_accept */
        {false, false, false, false}, /* !advisory_only */
    };
    bool all_auth_ok = true;
    for (size_t k = 0; k < 4u; k++) {
        bad = fx.base_in;
        bad.forecasts[k].advisory_only = flags_matrix[k][0];
        bad.forecasts[k].may_execute = flags_matrix[k][1];
        bad.forecasts[k].may_accept = flags_matrix[k][2];
        bad.forecasts[k].may_schedule = flags_matrix[k][3];
        if (!aa_expect_rejected(&fx, fx.b, &bad,
                                VCS_ZCODE_ATTENTION_ADVISORY_AUTHORITY))
            all_auth_ok = false;
    }
    AA_CHECK("check3-non-advisory-authority-rejected", all_auth_ok);

    /* Hardening: AUTHORITY is never masked by INVALID prob_bp or BINDING. */
    bad = fx.base_in;
    bad.forecasts[0].may_schedule = true;
    bad.forecasts[0].prob_bp = 20000u;
    AA_CHECK("check3-authority-before-invalid-prob",
             aa_expect_rejected(&fx, fx.b, &bad,
                                VCS_ZCODE_ATTENTION_ADVISORY_AUTHORITY));

    aa_build_input(&bad, 1u, &fx.focus, &fx.b[1], 7000u, 4000u, 6000u, 6000u,
                   15000u, 4000);
    bad.forecasts[2].may_execute = true;
    AA_CHECK("check3-authority-before-missing-frontier",
             aa_expect_rejected(&fx, fx.b, &bad,
                                VCS_ZCODE_ATTENTION_ADVISORY_AUTHORITY));
    return failures;
}

static int aa_test_checks4_to_6_roots_frontier_cost(void)
{
    int failures = 0;
    struct aa_pair_fixture fx;
    (void)aa_init_pair_fixture(&fx);

    /* Check 4: story_graph_root / focus_root / attention_bid_root mismatch. */
    struct vcs_zcode_attention_advisory_input_v1 bad = fx.base_in;
    bad.forecasts[0].story_graph_root[0] ^= 0xFFu;
    AA_CHECK("check4-story-graph-root-mismatch",
             aa_expect_rejected(&fx, fx.b, &bad,
                                VCS_ZCODE_ATTENTION_ADVISORY_BINDING));

    bad = fx.base_in;
    bad.forecasts[2].focus_root[0] ^= 0xFFu;
    AA_CHECK("check4-focus-root-mismatch",
             aa_expect_rejected(&fx, fx.b, &bad,
                                VCS_ZCODE_ATTENTION_ADVISORY_BINDING));

    bad = fx.base_in;
    bad.forecasts[3].attention_bid_root[0] ^= 0xFFu;
    AA_CHECK("check4-attention-bid-root-mismatch",
             aa_expect_rejected(&fx, fx.b, &bad,
                                VCS_ZCODE_ATTENTION_ADVISORY_BINDING));

    /* Check 5: Bid missing from frontier_indices -> BINDING + 0 rows. */
    aa_build_input(&bad, 1u, &fx.focus, &fx.b[1], 7000u, 4000u, 6000u, 6000u,
                   15000u, 4000);
    AA_CHECK("check5-bid-missing-from-frontier",
             aa_expect_rejected(&fx, fx.b, &bad,
                                VCS_ZCODE_ATTENTION_ADVISORY_BINDING));

    /* Check 5b: Duplicate frontier_indices -> BINDING + 0 rows. */
    const size_t dup_fidx[2] = {0u, 0u};
    struct vcs_zcode_attention_advisory_row_v1 out[8];
    memset(out, 0xAB, sizeof(out));
    size_t count = 3u;
    enum vcs_zcode_attention_advisory_error dup_err =
        vcs_zcode_attention_advisory_project(&fx.focus, fx.b, fx.h, 2u,
                                             dup_fidx, 2u, &fx.base_in, 1u,
                                             out, 8u, &count);
    AA_CHECK("check5-duplicate-frontier-indices-binding",
             dup_err == VCS_ZCODE_ATTENTION_ADVISORY_BINDING &&
                 count == 0u && aa_all_zero(out, sizeof(out)));

    /* Check 6: Clear VCS_ZCODE_ATTENTION_METRIC_COST on Slot 2 -> BINDING. */
    struct vcs_zcode_attention_bid_v1 b_nocost[2] = {fx.b[0], fx.b[1]};
    b_nocost[0].observed_metrics &=
        (uint16_t)~VCS_ZCODE_ATTENTION_METRIC_COST;
    aa_build_input(&bad, 0u, &fx.focus, &b_nocost[0], 7000u, 5000u, 6000u,
                   6000u, 15000u, 4000);
    AA_CHECK("check6-cost-metric-clear-binding",
             aa_expect_rejected(&fx, b_nocost, &bad,
                                VCS_ZCODE_ATTENTION_ADVISORY_BINDING));
    return failures;
}

struct aa_nine_fixture {
    struct vcs_zcode_focus_v1 focus;
    struct vcs_zcode_heuristic_v1 h[9];
    struct vcs_zcode_attention_bid_v1 b[9];
    size_t fidx[16];
};

static bool aa_init_nine_fixture(struct aa_nine_fixture *fx)
{
    memset(fx, 0, sizeof(*fx));
    aa_valid_focus(&fx->focus);
    for (size_t i = 0; i < 9u; i++) {
        aa_valid_heuristic(&fx->h[i], (uint8_t)(130u + i));
        aa_valid_bid(&fx->b[i], &fx->focus, &fx->h[i],
                     (uint16_t)(5000u + i * 400u),
                     (uint16_t)(4000u + i * 200u),
                     (uint64_t)(100u + i * 50u));
    }
    struct vcs_zcode_attention_frontier_query q;
    aa_build_frontier_query(&q, &fx->focus, &fx->b[0]);
    struct vcs_zcode_attention_choice_report report;
    enum vcs_zcode_attention_error ferr = vcs_zcode_attention_frontier_choose(
        fx->b, 9u, fx->h, &q, fx->fidx, 16u, &report);
    return ferr == VCS_ZCODE_ATTENTION_OK &&
        report.frontier.returned_count == 9u;
}

static bool aa_rows_match_frontier(
    const struct vcs_zcode_attention_advisory_row_v1 *out,
    const size_t *fidx, size_t count)
{
    for (size_t i = 0; i < count; i++) {
        bool seen = false;
        for (size_t j = 0; j < count; j++) {
            if (out[j].bid_index == fidx[i])
                seen = true;
        }
        if (!seen)
            return false;
    }
    return true;
}

static int aa_test_check7_uncalibrated(void)
{
    int failures = 0;
    struct aa_nine_fixture fx;
    AA_CHECK("check7-8-frontier-9-bids", aa_init_nine_fixture(&fx));

    struct vcs_zcode_attention_advisory_input_v1 in[3];
    aa_build_input(&in[0], fx.fidx[0], &fx.focus, &fx.b[fx.fidx[0]],
                   9000u, fx.b[fx.fidx[0]].blocker_relief_bp, 9000u, 9000u,
                   0u, 8000);
    aa_build_input(&in[1], fx.fidx[1], &fx.focus, &fx.b[fx.fidx[1]],
                   8000u, fx.b[fx.fidx[1]].blocker_relief_bp, 8000u, 8000u,
                   10000u, 0);
    aa_build_input(&in[2], fx.fidx[2], &fx.focus, &fx.b[fx.fidx[2]],
                   7000u, fx.b[fx.fidx[2]].blocker_relief_bp, 7000u, 7000u,
                   10000u, -2500);

    struct vcs_zcode_attention_advisory_row_v1 out[8];
    size_t count = 0u;
    enum vcs_zcode_attention_advisory_error err =
        vcs_zcode_attention_advisory_project(&fx.focus, fx.b, fx.h, 9u,
                                             fx.fidx, 9u, in, 3u, out, 8u,
                                             &count);
    bool all_zero_rank = err == VCS_ZCODE_ATTENTION_ADVISORY_OK &&
        count == 3u && out[0].rank_key == 0u && out[1].rank_key == 0u &&
        out[2].rank_key == 0u;
    bool lex_sorted = memcmp(out[0].bid_root, out[1].bid_root, 32u) < 0 &&
        memcmp(out[1].bid_root, out[2].bid_root, 32u) < 0;
    AA_CHECK("check7-uncalibrated-rank0-sorted", all_zero_rank && lex_sorted);

    aa_build_input(&in[0], fx.fidx[0], &fx.focus, &fx.b[fx.fidx[0]],
                   8000u, fx.b[fx.fidx[0]].blocker_relief_bp, 8000u, 8000u,
                   50000u, 15000);
    err = vcs_zcode_attention_advisory_project(&fx.focus, fx.b, fx.h, 9u,
                                               fx.fidx, 9u, in, 1u, out, 8u,
                                               &count);
    AA_CHECK("check7-bss-clamp-10000",
             err == VCS_ZCODE_ATTENTION_ADVISORY_OK && count == 1u &&
                 out[0].skill_bp == 10000u &&
                 out[0].rank_key == out[0].guided_bp);
    return failures;
}

static int aa_test_check8_capacity_and_immutability(void)
{
    int failures = 0;
    struct aa_nine_fixture fx;
    (void)aa_init_nine_fixture(&fx);
    struct vcs_zcode_focus_v1 focus_snap = fx.focus;
    struct vcs_zcode_attention_bid_v1 b_snap[9];
    memcpy(b_snap, fx.b, sizeof(fx.b));

    struct vcs_zcode_attention_advisory_input_v1 in[9];
    for (size_t i = 0; i < 9u; i++) {
        aa_build_input(&in[i], fx.fidx[i], &fx.focus, &fx.b[fx.fidx[i]],
                       7000u, fx.b[fx.fidx[i]].blocker_relief_bp, 7000u,
                       7000u, 10000u, 5000);
    }

    struct vcs_zcode_attention_advisory_row_v1 out[8], sentinel[8];
    memset(sentinel, 0x5A, sizeof(sentinel));
    memcpy(out, sentinel, sizeof(out));
    size_t count = 9u;
    enum vcs_zcode_attention_advisory_error err =
        vcs_zcode_attention_advisory_project(&fx.focus, fx.b, fx.h, 9u,
                                             fx.fidx, 9u, in, 9u, out, 8u,
                                             &count);
    AA_CHECK("check8-9rows-capacity-buffer-unchanged",
             err == VCS_ZCODE_ATTENTION_ADVISORY_CAPACITY && count == 0u &&
                 memcmp(out, sentinel, sizeof(out)) == 0);

    err = vcs_zcode_attention_advisory_project(&fx.focus, fx.b, fx.h, 9u,
                                               fx.fidx, 9u, in, 8u, out, 8u,
                                               &count);
    bool match = err == VCS_ZCODE_ATTENTION_ADVISORY_OK && count == 8u &&
        aa_rows_match_frontier(out, fx.fidx, 8u);
    bool immutable = memcmp(&fx.focus, &focus_snap, sizeof(fx.focus)) == 0 &&
        memcmp(fx.b, b_snap, sizeof(fx.b)) == 0;
    AA_CHECK("check8-frontier-vector-and-immutability", match && immutable);

    err = vcs_zcode_attention_advisory_project(
        &fx.focus, fx.b, fx.h, 9u, fx.fidx, 9u, in, 1u, out, 8u,
        (size_t *)&fx.focus);
    AA_CHECK("check8-alias-rejected",
             err == VCS_ZCODE_ATTENTION_ADVISORY_ALIAS);

    /* Alias check BEFORE capacity: 9 rows + out_count aliased into in[8]. */
    struct vcs_zcode_attention_advisory_input_v1 in8_snap = in[8];
    err = vcs_zcode_attention_advisory_project(
        &fx.focus, fx.b, fx.h, 9u, fx.fidx, 9u, in, 9u, out, 8u,
        &in[8].bid_index);
    AA_CHECK("check8-alias-before-capacity-untouched",
             err == VCS_ZCODE_ATTENTION_ADVISORY_ALIAS &&
                 memcmp(&in[8], &in8_snap, sizeof(in8_snap)) == 0);
    return failures;
}

static bool aa_store_focus_cas(const char *workspace,
                               const struct vcs_zcode_focus_v1 *focus,
                               uint8_t root_out[32])
{
    uint8_t wire[VCS_ZCODE_FOCUS_WIRE_BYTES];
    return vcs_object_store_init(workspace) &&
        vcs_zcode_focus_root(focus, root_out) == VCS_ZCODE_FOCUS_OK &&
        vcs_zcode_focus_serialize(focus, wire) == VCS_ZCODE_FOCUS_OK &&
        vcs_object_put_addressed(workspace, root_out, wire, sizeof(wire));
}

static bool aa_no_forbidden_schedule_verb(const char *wire)
{
    /* "schedule" may appear ONLY inside the explicit "may_schedule":false key. */
    const char *p = wire;
    while ((p = strstr(p, "schedule")) != NULL) {
        if (p < wire + 4 || memcmp(p - 4, "may_schedule", 12u) != 0)
            return false;
        p += 8;
    }
    return true;
}

static bool aa_wire_has_boundary(const char *wire, size_t len,
                                 enum zcl_command_exit code)
{
    static const char *const required[5] = {
        "\"advisory_only\":true",
        "\"may_execute\":false",
        "\"may_accept\":false",
        "\"may_schedule\":false",
        "\"stored\":false",
    };
    if (code != ZCL_COMMAND_EXIT_OK || len == 0u || len > 2048u)
        return false;
    for (size_t i = 0; i < 5u; i++) {
        if (!strstr(wire, required[i]))
            return false;
    }
    return !strstr(wire, "zatoshis") && aa_no_forbidden_schedule_verb(wire);
}

static bool aa_wire_has_row_fields(const char *wire)
{
    static const char *const fields[7] = {
        "\"cpu_saved_bp\":",
        "\"unblock_bp\":",
        "\"model_cost_eff_bp\":",
        "\"review_defect_bp\":",
        "\"rank_key\":",
        "\"n_eff_bp\":25000",
        "\"bss_bp\":5000",
    };
    for (size_t i = 0; i < 7u; i++) {
        if (!strstr(wire, fields[i]))
            return false;
    }
    return true;
}

static int aa_count_dir_entries(const char *dir)
{
    DIR *d = opendir(dir);
    if (!d)
        return -1;
    int n = 0;
    struct dirent *e;
    while ((e = readdir(d)) != NULL) {
        if (strcmp(e->d_name, ".") != 0 && strcmp(e->d_name, "..") != 0)
            n++;
    }
    closedir(d);
    return n;
}

static int aa_test_check9_empty_and_check10(void)
{
    int failures = 0;
    const struct zcl_command_registry *reg = zcl_command_catalog();
    const struct zcl_command_spec *spec =
        zcl_command_registry_find(reg, "story.attention", NULL);
    bool spec_ok = spec != NULL &&
        spec->budget_bytes == (int)ZCL_COMMAND_STATUS_BUDGET &&
        strcmp(spec->output_schema, "zcl.attention_advisory.v1") == 0;
    AA_CHECK("check9-spec-registered", spec_ok);
    if (!spec)
        return failures;

    char empty_dir[512];
    test_make_tmpdir(empty_dir, sizeof(empty_dir), "zcode_attn_adv", "empty");
    struct json_value empty_in;
    json_init(&empty_in);
    json_set_object(&empty_in);
    (void)json_push_kv_str(&empty_in, "datadir", empty_dir);

    struct zcl_command_context ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.registry = reg;
    ctx.source_root = empty_dir;
    char wire[4096];
    enum zcl_command_exit code = ZCL_COMMAND_EXIT_INTERNAL;
    size_t len = zcl_command_registry_execute_json(
        reg, spec, &ctx, &empty_in, false, "story.attention", NULL,
        (size_t)spec->budget_bytes, 0u, NULL, wire, sizeof(wire), &code);
    json_free(&empty_in);

    AA_CHECK("check9-empty-leaf-budget-and-boundary",
             aa_wire_has_boundary(wire, len, code));
    AA_CHECK("check10-empty-datadir-untouched",
             aa_count_dir_entries(empty_dir) == 0);
    test_rm_rf(empty_dir);
    return failures;
}

static bool aa_seed_cas_leaf_fixture(const char *cas_dir,
                                     char focus_hex[65], char b_csv[140],
                                     char h_csv[140], char f_csv[600])
{
    struct vcs_zcode_focus_v1 focus;
    aa_valid_focus(&focus);
    uint8_t focus_root[32];
    if (!aa_store_focus_cas(cas_dir, &focus, focus_root))
        return false;

    struct vcs_zcode_heuristic_v1 h[2];
    struct vcs_zcode_attention_bid_v1 b[2];
    uint8_t h_root[2][32], b_root[2][32], f_root[8][32];
    aa_valid_heuristic(&h[0], 151u);
    aa_valid_heuristic(&h[1], 152u);
    aa_valid_bid(&b[0], &focus, &h[0], 8000u, 5000u, 200u);
    aa_valid_bid(&b[1], &focus, &h[1], 7000u, 7000u, 100u);
    for (size_t i = 0; i < 2u; i++) {
        if (vcs_zcode_attention_store_pair(cas_dir, &h[i], &b[i],
                                           h_root[i], b_root[i]) !=
            VCS_ZCODE_ATTENTION_OK)
            return false;
        const uint16_t probs[4] = {
            (uint16_t)(7000u + i * 1000u), b[i].blocker_relief_bp,
            (uint16_t)(6000u + i * 1000u), (uint16_t)(5000u + i * 1000u),
        };
        for (size_t s = 0; s < 4u; s++) {
            struct vcs_zcode_forecast_v1 fc;
            aa_valid_forecast(&fc, &focus, &b[i], probs[s], (uint8_t)s);
            if (vcs_zcode_forecast_store(cas_dir, &fc, f_root[i * 4u + s]) !=
                VCS_ZCODE_FORECAST_OK)
                return false;
        }
    }

    char hex_a[65], hex_b[65];
    zcl_hex_encode(focus_root, 32u, focus_hex);
    zcl_hex_encode(b_root[0], 32u, hex_a);
    zcl_hex_encode(b_root[1], 32u, hex_b);
    snprintf(b_csv, 140u, "%s,%s", hex_a, hex_b);
    zcl_hex_encode(h_root[0], 32u, hex_a);
    zcl_hex_encode(h_root[1], 32u, hex_b);
    snprintf(h_csv, 140u, "%s,%s", hex_a, hex_b);
    f_csv[0] = '\0';
    for (size_t i = 0; i < 8u; i++) {
        char fhex[65];
        zcl_hex_encode(f_root[i], 32u, fhex);
        if (i > 0u)
            strncat(f_csv, ",", 600u - strlen(f_csv) - 1u);
        strncat(f_csv, fhex, 600u - strlen(f_csv) - 1u);
    }
    return true;
}

static int aa_test_check9_cas_leaf(void)
{
    int failures = 0;
    const struct zcl_command_registry *reg = zcl_command_catalog();
    const struct zcl_command_spec *spec =
        zcl_command_registry_find(reg, "story.attention", NULL);
    if (!spec)
        return 1;

    char cas_dir[512], focus_hex[65], b_csv[140], h_csv[140], f_csv[600];
    test_make_tmpdir(cas_dir, sizeof(cas_dir), "zcode_attn_adv", "cas");
    AA_CHECK("check9-cas-fixture-stored",
             aa_seed_cas_leaf_fixture(cas_dir, focus_hex, b_csv, h_csv,
                                      f_csv));

    struct json_value cas_in;
    json_init(&cas_in);
    json_set_object(&cas_in);
    (void)json_push_kv_str(&cas_in, "workspace", cas_dir);
    (void)json_push_kv_str(&cas_in, "focus_root", focus_hex);
    (void)json_push_kv_str(&cas_in, "bid_roots", b_csv);
    (void)json_push_kv_str(&cas_in, "heuristic_roots", h_csv);
    (void)json_push_kv_str(&cas_in, "forecast_roots", f_csv);
    (void)json_push_kv_int(&cas_in, "n_eff_bp", 25000);
    (void)json_push_kv_int(&cas_in, "bss_bp", 5000);

    struct zcl_command_context ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.registry = reg;
    ctx.source_root = cas_dir;
    char wire[4096];
    enum zcl_command_exit code = ZCL_COMMAND_EXIT_INTERNAL;
    size_t len = zcl_command_registry_execute_json(
        reg, spec, &ctx, &cas_in, false, "story.attention", NULL,
        (size_t)spec->budget_bytes, 0u, NULL, wire, sizeof(wire), &code);
    json_free(&cas_in);

    AA_CHECK("check9-cas-leaf-budget-and-fields",
             aa_wire_has_boundary(wire, len, code) &&
                 aa_wire_has_row_fields(wire));
    test_rm_rf(cas_dir);
    return failures;
}

static bool aa_append_csv_hex(char *dst, size_t dst_cap,
                              const uint8_t root[32], bool first)
{
    char hex[65];
    zcl_hex_encode(root, 32u, hex);
    size_t used = strlen(dst);
    size_t need = (first ? 0u : 1u) + 64u;
    if (used + need >= dst_cap)
        return false;
    if (!first)
        dst[used++] = ',';
    memcpy(dst + used, hex, 65u);
    return true;
}

static bool aa_seed_maxwidth_8row_fixture(const char *cas_dir,
                                          char focus_hex[65],
                                          char b_csv[600], char h_csv[600],
                                          char f_csv[2200])
{
    struct vcs_zcode_focus_v1 focus;
    aa_valid_focus(&focus);
    uint8_t focus_root[32];
    if (!aa_store_focus_cas(cas_dir, &focus, focus_root))
        return false;
    zcl_hex_encode(focus_root, 32u, focus_hex);
    b_csv[0] = '\0';
    h_csv[0] = '\0';
    f_csv[0] = '\0';

    for (size_t i = 0; i < 8u; i++) {
        struct vcs_zcode_heuristic_v1 h;
        struct vcs_zcode_attention_bid_v1 b;
        uint8_t h_root[32], b_root[32];
        aa_valid_heuristic(&h, (uint8_t)(180u + i));
        aa_valid_bid(&b, &focus, &h, (uint16_t)(5000u + i * 500u),
                     10000u, (uint64_t)(100u + i * 50u));
        if (vcs_zcode_attention_store_pair(cas_dir, &h, &b, h_root, b_root) !=
                VCS_ZCODE_ATTENTION_OK ||
            !aa_append_csv_hex(b_csv, 600u, b_root, i == 0u) ||
            !aa_append_csv_hex(h_csv, 600u, h_root, i == 0u))
            return false;
        for (size_t s = 0; s < 4u; s++) {
            struct vcs_zcode_forecast_v1 fc;
            uint8_t f_root[32];
            aa_valid_forecast(&fc, &focus, &b, 10000u, (uint8_t)s);
            if (vcs_zcode_forecast_store(cas_dir, &fc, f_root) !=
                    VCS_ZCODE_FORECAST_OK ||
                !aa_append_csv_hex(f_csv, 2200u, f_root, i == 0u && s == 0u))
                return false;
        }
    }
    return true;
}

static int aa_test_check9_maxwidth_8rows_truncation(void)
{
    int failures = 0;
    const struct zcl_command_registry *reg = zcl_command_catalog();
    const struct zcl_command_spec *spec =
        zcl_command_registry_find(reg, "story.attention", NULL);
    if (!spec)
        return 1;

    char cas_dir[512], focus_hex[65], b_csv[600], h_csv[600], f_csv[2200];
    test_make_tmpdir(cas_dir, sizeof(cas_dir), "zcode_attn_adv", "max8");
    AA_CHECK("check9-max8-fixture-stored",
             aa_seed_maxwidth_8row_fixture(cas_dir, focus_hex, b_csv, h_csv,
                                           f_csv));

    struct json_value cas_in;
    json_init(&cas_in);
    json_set_object(&cas_in);
    (void)json_push_kv_str(&cas_in, "workspace", cas_dir);
    (void)json_push_kv_str(&cas_in, "focus_root", focus_hex);
    (void)json_push_kv_str(&cas_in, "bid_roots", b_csv);
    (void)json_push_kv_str(&cas_in, "heuristic_roots", h_csv);
    (void)json_push_kv_str(&cas_in, "forecast_roots", f_csv);
    (void)json_push_kv_int(&cas_in, "n_eff_bp", 100000000);
    (void)json_push_kv_int(&cas_in, "bss_bp", 10000);

    struct zcl_command_context ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.registry = reg;
    ctx.source_root = cas_dir;
    char wire[4096];
    enum zcl_command_exit code = ZCL_COMMAND_EXIT_INTERNAL;
    size_t len = zcl_command_registry_execute_json(
        reg, spec, &ctx, &cas_in, false, "story.attention", NULL,
        (size_t)spec->budget_bytes, 0u, NULL, wire, sizeof(wire), &code);
    json_free(&cas_in);

    bool trunc_ok = aa_wire_has_boundary(wire, len, code) &&
        strstr(wire, "\"truncated\":true") != NULL &&
        strstr(wire, "\"total_rows\":8") != NULL &&
        strstr(wire, "\"n_eff_bp\":100000000") != NULL &&
        strstr(wire, "\"bss_bp\":10000") != NULL;
    AA_CHECK("check9-max8-clean-truncation-under-2048", trunc_ok);
    test_rm_rf(cas_dir);
    return failures;
}

static int aa_test_cas_loaders_direct(void)
{
    int failures = 0;
    char cas_dir[512];
    test_make_tmpdir(cas_dir, sizeof(cas_dir), "zcode_attn_adv", "loaders");

    struct vcs_zcode_focus_v1 focus, loaded_focus;
    struct vcs_zcode_heuristic_v1 h, loaded_h;
    struct vcs_zcode_attention_bid_v1 b, loaded_b;
    uint8_t focus_root[32], h_root[32], b_root[32];
    uint8_t zero_root[32] = {0}, missing_root[32];
    aa_root(missing_root, 0x99u);
    aa_valid_focus(&focus);
    aa_valid_heuristic(&h, 199u);
    aa_valid_bid(&b, &focus, &h, 7500u, 5500u, 150u);

    bool seeded = aa_store_focus_cas(cas_dir, &focus, focus_root) &&
        vcs_zcode_attention_store_pair(cas_dir, &h, &b, h_root, b_root) ==
            VCS_ZCODE_ATTENTION_OK;
    AA_CHECK("loaders-cas-seeded", seeded);

    AA_CHECK("loaders-focus-roundtrip",
             vcs_zcode_attention_advisory_load_focus(
                 cas_dir, focus_root, &loaded_focus) ==
                 VCS_ZCODE_ATTENTION_ADVISORY_OK &&
                 memcmp(&focus, &loaded_focus, sizeof(focus)) == 0);
    AA_CHECK("loaders-bid-roundtrip",
             vcs_zcode_attention_advisory_load_bid(
                 cas_dir, b_root, &loaded_b) ==
                 VCS_ZCODE_ATTENTION_ADVISORY_OK &&
                 memcmp(&b, &loaded_b, sizeof(b)) == 0);
    AA_CHECK("loaders-heuristic-roundtrip",
             vcs_zcode_attention_advisory_load_heuristic(
                 cas_dir, h_root, &loaded_h) ==
                 VCS_ZCODE_ATTENTION_ADVISORY_OK &&
                 memcmp(&h, &loaded_h, sizeof(h)) == 0);

    /* Alias workspace into out leaves out untouched across all 3 loaders. */
    struct vcs_zcode_focus_v1 f_alias;
    memset(&f_alias, 0x41, sizeof(f_alias));
    ((char *)&f_alias)[7] = '\0';
    struct vcs_zcode_focus_v1 f_snap = f_alias;
    AA_CHECK("loaders-focus-workspace-alias",
             vcs_zcode_attention_advisory_load_focus(
                 (const char *)&f_alias, focus_root, &f_alias) ==
                 VCS_ZCODE_ATTENTION_ADVISORY_ALIAS &&
                 memcmp(&f_alias, &f_snap, sizeof(f_snap)) == 0);

    struct vcs_zcode_attention_bid_v1 b_alias;
    memset(&b_alias, 0x42, sizeof(b_alias));
    ((char *)&b_alias)[7] = '\0';
    struct vcs_zcode_attention_bid_v1 b_snap = b_alias;
    AA_CHECK("loaders-bid-workspace-alias",
             vcs_zcode_attention_advisory_load_bid(
                 (const char *)&b_alias, b_root, &b_alias) ==
                 VCS_ZCODE_ATTENTION_ADVISORY_ALIAS &&
                 memcmp(&b_alias, &b_snap, sizeof(b_snap)) == 0);

    struct vcs_zcode_heuristic_v1 h_alias;
    memset(&h_alias, 0x43, sizeof(h_alias));
    ((char *)&h_alias)[7] = '\0';
    struct vcs_zcode_heuristic_v1 h_snap = h_alias;
    AA_CHECK("loaders-heuristic-workspace-alias",
             vcs_zcode_attention_advisory_load_heuristic(
                 (const char *)&h_alias, h_root, &h_alias) ==
                 VCS_ZCODE_ATTENTION_ADVISORY_ALIAS &&
                 memcmp(&h_alias, &h_snap, sizeof(h_snap)) == 0);

    /* Zero root -> BINDING; missing root -> CAS; NULL -> NULL. */
    bool neg_ok =
        vcs_zcode_attention_advisory_load_focus(cas_dir, zero_root,
                                                &loaded_focus) ==
            VCS_ZCODE_ATTENTION_ADVISORY_BINDING &&
        vcs_zcode_attention_advisory_load_bid(cas_dir, missing_root,
                                              &loaded_b) ==
            VCS_ZCODE_ATTENTION_ADVISORY_CAS &&
        vcs_zcode_attention_advisory_load_heuristic(NULL, h_root,
                                                    &loaded_h) ==
            VCS_ZCODE_ATTENTION_ADVISORY_NULL;
    AA_CHECK("loaders-fail-closed-negatives", neg_ok);
    test_rm_rf(cas_dir);
    return failures;
}

int test_zcode_attention_advisory(void)
{
    int failures = 0;
    failures += aa_test_check1_rank_and_sort();
    failures += aa_test_checks2_and_3_slot1_and_authority();
    failures += aa_test_checks4_to_6_roots_frontier_cost();
    failures += aa_test_check7_uncalibrated();
    failures += aa_test_check8_capacity_and_immutability();
    failures += aa_test_check9_empty_and_check10();
    failures += aa_test_check9_cas_leaf();
    failures += aa_test_check9_maxwidth_8rows_truncation();
    failures += aa_test_cas_loaders_direct();
    AA_CHECK("error-string-binding",
             strcmp(vcs_zcode_attention_advisory_error_string(
                        VCS_ZCODE_ATTENTION_ADVISORY_BINDING),
                    "binding") == 0);
    return failures;
}
