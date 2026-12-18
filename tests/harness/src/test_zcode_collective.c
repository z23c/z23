/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: Adversarial falsifier suite for strictly advisory BELIEF,
 * QUESTION (20-question pilot), and KNOWLEDGE views (zcl.collective.v1). */
#include "vcs/zcode_collective.h"
#include "vcs/zcode_kpi_predict.h"

#include "base/hex.h"
#include "test/test_core.h"

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>

static int col_check(const char *name, bool ok)
{
    printf("  zcode_collective: %s... %s\n", name, ok ? "OK" : "FAIL");
    return ok ? 0 : 1;
}

static void col_fill_root(uint8_t out[32], uint8_t tag)
{
    for (size_t i = 0; i < 32; i++)
        out[i] = (uint8_t)(tag ^ (uint8_t)(i * 13u + 7u));
}

static bool col_flags_advisory(bool advisory_only, bool may_execute,
                               bool may_accept, bool may_schedule)
{
    return advisory_only && !may_execute && !may_accept && !may_schedule;
}

static void col_make_story(struct zcl_story_event_v1 events[7],
                           struct zcl_story_graph_v1 *graph,
                           size_t count, uint8_t tag)
{
    for (size_t i = 0; i < 7; i++) {
        memset(&events[i], 0, sizeof(events[i]));
        events[i].schema_version = ZCL_STORY_GRAPH_VERSION;
        events[i].kind = (uint8_t)(i + 1u);
        events[i].status = ZCL_ONTOLOGY_PROVED;
        col_fill_root(events[i].universe_root, (uint8_t)(tag + 1u));
        col_fill_root(events[i].context_root, (uint8_t)(tag + 2u));
        col_fill_root(events[i].scene_root, (uint8_t)(tag + 10u + i));
        col_fill_root(events[i].entity_root, (uint8_t)(tag + 3u));
        col_fill_root(events[i].action_root, (uint8_t)(tag + 20u + i));
        col_fill_root(events[i].event_root, (uint8_t)(tag + 30u + i));
        col_fill_root(events[i].evidence_root, (uint8_t)(tag + 40u + i));
        if (i > 0)
            memcpy(events[i].cause_event_root, events[i - 1u].event_root, 32);
    }
    memset(graph, 0, sizeof(*graph));
    graph->schema_version = ZCL_STORY_GRAPH_VERSION;
    graph->event_count = count;
    graph->events = events;
}

static void col_make_focus(struct vcs_zcode_focus_v1 *focus,
                           const struct zcl_story_graph_v1 *graph,
                           uint8_t tag)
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
    col_fill_root(focus->task_root, (uint8_t)(tag + 1u));
    col_fill_root(focus->goal_root, (uint8_t)(tag + 2u));
    col_fill_root(focus->source_universe_root, (uint8_t)(tag + 3u));
    col_fill_root(focus->context_root, (uint8_t)(tag + 4u));
    (void)zcl_story_graph_v1_root(graph, focus->story_graph_root);
    (void)vcs_zcode_focus_claim_set_root(NULL, 0, focus->claim_set_root);
    col_fill_root(focus->required_evidence_root, (uint8_t)(tag + 5u));
    col_fill_root(focus->authority_limits_root, (uint8_t)(tag + 6u));
}

static void col_make_heuristic(struct vcs_zcode_heuristic_v1 *h,
                               const struct vcs_zcode_focus_v1 *focus,
                               uint8_t app_tag, uint8_t rule_tag)
{
    vcs_zcode_heuristic_init(h);
    h->evaluator_count = 1u;
    h->parent_count = 0u;
    memcpy(h->task_root, focus->task_root, 32);
    memcpy(h->source_root, focus->source_universe_root, 32);
    memcpy(h->agent_context_root, focus->context_root, 32);
    col_fill_root(h->ontology_context_root, 0x31u);
    col_fill_root(h->applicability_root, app_tag);
    col_fill_root(h->observed_features_root, (uint8_t)(rule_tag + 1u));
    col_fill_root(h->proposed_rule_root, rule_tag);
    col_fill_root(h->expected_effect_root, (uint8_t)(rule_tag + 2u));
    col_fill_root(h->proposal_input_root, (uint8_t)(rule_tag + 3u));
    col_fill_root(h->study_root, (uint8_t)(rule_tag + 4u));
    col_fill_root(h->preregistration_root, (uint8_t)(rule_tag + 5u));
    col_fill_root(h->provenance_root, (uint8_t)(rule_tag + 6u));
    col_fill_root(h->evaluator_roots[0], 0x39u);
    h->requested_cpu_seconds = 30u;
    h->requested_processes = 2u;
    h->requested_memory_bytes = 64u * 1024u * 1024u;
    h->requested_context_bytes = 16u * 1024u;
    h->requested_output_bytes = 64u * 1024u;
}

static void col_make_bid(struct vcs_zcode_attention_bid_v1 *bid,
                         const struct vcs_zcode_focus_v1 *focus,
                         const struct vcs_zcode_heuristic_v1 *h,
                         uint16_t ig_bp, uint16_t val_bp, uint64_t cost_mu,
                         uint16_t observed_metrics, uint8_t ev_tag)
{
    vcs_zcode_attention_bid_init(bid);
    bid->priority_class = VCS_ZCODE_ATTENTION_P2_PRODUCTIVITY;
    (void)vcs_zcode_focus_root(focus, bid->focus_root);
    memcpy(bid->task_root, focus->task_root, 32);
    memcpy(bid->source_root, focus->source_universe_root, 32);
    (void)vcs_zcode_heuristic_root(h, bid->heuristic_root);
    col_fill_root(bid->priority_policy_root, 0x51u);
    memcpy(bid->bid_evaluator_root, h->evaluator_roots[0], 32);
    col_fill_root(bid->evidence_root, ev_tag);
    bid->expected_user_value_bp = val_bp;
    bid->information_gain_bp = ig_bp;
    bid->blocker_relief_bp = 4000u;
    bid->reuse_potential_bp = 4500u;
    bid->evidence_strength_bp = 5000u;
    bid->risk_bp = 1500u;
    bid->overlap_bp = 1000u;
    bid->observed_metrics = observed_metrics;
    bid->expected_latency_us = 250000u;
    bid->expected_cost_milliunits = cost_mu;
}

static void col_make_forecast(struct vcs_zcode_forecast_v1 *f,
                              const uint8_t focus_root[32],
                              const uint8_t subject_root[32],
                              const uint8_t basis_root[32],
                              uint16_t prob_bp, const char *predictor)
{
    vcs_zcode_forecast_init(f);
    f->subject_kind = VCS_ZCODE_FORECAST_SUBJECT_CLAIM;
    f->forecast_kind = VCS_ZCODE_FORECAST_BINARY_OUTCOME;
    f->target_story_step = ZCL_STORY_EVENT_TEST_COMPLETES;
    f->prob_bp = prob_bp;
    f->created_unix = 1700000100;
    f->horizon_unix = 1700003600;
    memcpy(f->subject_root, subject_root, 32);
    memcpy(f->focus_root, focus_root, 32);
    col_fill_root(f->story_graph_root, 0x62u);
    col_fill_root(f->attention_bid_root, 0x63u);
    memcpy(f->resolved_basis_root, basis_root, 32);
    memset(f->predictor_id, 0, sizeof(f->predictor_id));
    memcpy(f->predictor_id, predictor, strlen(predictor));
    (void)vcs_zcode_forecast_set_rationale(f, "Advisory forecast basis");
}

static void col_make_statement(struct vcs_zcode_science_statement_v1 *st,
                               struct vcs_zcode_science_relation_set_v1 *rel,
                               uint8_t profile, uint8_t rel_type,
                               uint8_t tag)
{
    memset(rel, 0, sizeof(*rel));
    rel->schema_version = VCS_ZCODE_SCIENCE_RELATION_SET_VERSION;
    if (rel_type != 0u) {
        rel->row_count = 1u;
        rel->rows[0].type = rel_type;
        col_fill_root(rel->rows[0].statement_root, (uint8_t)(tag + 0x40u));
    }

    memset(st, 0, sizeof(*st));
    st->schema_version = VCS_ZCODE_SCIENCE_STATEMENT_VERSION;
    st->profile = profile;
    st->access = VCS_ZCODE_SCIENCE_ACCESS_PUBLIC;
    st->privacy = VCS_ZCODE_SCIENCE_PRIVACY_PUBLIC;
    st->redistribution = VCS_ZCODE_SCIENCE_REDISTRIBUTION_PERMITTED;
    st->authorship = VCS_ZCODE_SCIENCE_AUTHORSHIP_ASSERTED;
    st->relation_types = rel_type != 0u
        ? VCS_ZCODE_SCIENCE_RELATION_MASK(rel_type) : 0u;
    st->relation_count = rel->row_count;
    col_fill_root(st->subject_root, (uint8_t)(tag + 1u));
    col_fill_root(st->predicate_body_root, (uint8_t)(tag + 2u));
    col_fill_root(st->profile_schema_root, (uint8_t)(tag + 3u));
    col_fill_root(st->provenance_root, (uint8_t)(tag + 4u));
    col_fill_root(st->activity_root, (uint8_t)(tag + 5u));
    col_fill_root(st->input_root, (uint8_t)(tag + 6u));
    col_fill_root(st->authorship_assertion_root, (uint8_t)(tag + 7u));
    col_fill_root(st->license_root, (uint8_t)(tag + 8u));
    col_fill_root(st->access_policy_root, (uint8_t)(tag + 9u));
    col_fill_root(st->privacy_policy_root, (uint8_t)(tag + 10u));
    col_fill_root(st->external_identifiers_root, (uint8_t)(tag + 11u));
    col_fill_root(st->citations_root, (uint8_t)(tag + 12u));
    (void)vcs_zcode_science_relation_set_root(rel, st->relations_root);
    st->observed_unix = 1700001000;
}

static void col_make_question_input(
    struct vcs_zcode_question_input_v1 *in,
    const struct vcs_zcode_focus_v1 *focus,
    const struct zcl_story_graph_v1 *graph,
    const struct vcs_zcode_attention_bid_v1 *bid,
    struct vcs_zcode_forecast_v1 *opt_forecast,
    uint8_t kind, uint8_t opt_count, uint8_t step, uint8_t tag)
{
    vcs_zcode_question_input_init(in);
    in->kind = kind;
    in->option_count = opt_count;
    in->target_story_step = step;
    (void)vcs_zcode_focus_root(focus, in->focus_root);
    (void)zcl_story_graph_v1_root(graph, in->story_graph_root);
    memcpy(in->evidence_root, graph->events[step - 1u].evidence_root, 32);
    if (bid->observed_metrics == VCS_ZCODE_ATTENTION_METRIC_REQUIRED)
        (void)vcs_zcode_attention_bid_root(bid, in->attention_bid_root);
    else
        col_fill_root(in->attention_bid_root, (uint8_t)(tag + 0x70u));
    col_fill_root(in->subject_root, tag);
    col_fill_root(in->applicability_root, (uint8_t)(tag + 0x20u));
    for (uint8_t i = 0; i < opt_count; i++)
        col_fill_root(in->option_roots[i], (uint8_t)(tag + 0x90u + i));
    in->focus = focus;
    in->story_graph = graph;
    in->attention_bid = bid;
    if (kind == VCS_ZCODE_QUESTION_PREDICT && opt_forecast) {
        uint8_t basis[32];
        col_fill_root(basis, (uint8_t)(tag + 0xb0u));
        col_make_forecast(opt_forecast, in->focus_root, in->subject_root,
                          basis, 6500u, "agent:neon/host-1");
        memcpy(opt_forecast->story_graph_root, in->story_graph_root, 32);
        memcpy(opt_forecast->attention_bid_root, in->attention_bid_root, 32);
        in->binary_forecast = opt_forecast;
    }
}

/* Falsifier 1: Non-advisory authority bit -> AUTHORITY; reserialize byte-identical
 * with authority byte == 1 << 0. */
static int col_test_f1_authority_and_wire(void)
{
    int failures = 0;
    uint8_t focus_r[32], subj_r[32], basis_r[32];
    col_fill_root(focus_r, 0x11u);
    col_fill_root(subj_r, 0x12u);
    col_fill_root(basis_r, 0x13u);

    struct vcs_zcode_forecast_v1 f;
    col_make_forecast(&f, focus_r, subj_r, basis_r, 5000u, "agent:neon/1");
    struct vcs_zcode_belief_view_v1 b, bp, bad_b;
    failures += col_check("f1-belief-project-ok",
        vcs_zcode_belief_project(focus_r, subj_r, &f, NULL, 1, NULL, &b) ==
            VCS_ZCODE_COLLECTIVE_OK);

    bad_b = b; bad_b.advisory_only = false;
    failures += col_check("f1-belief-reject-non-advisory",
        vcs_zcode_belief_validate(&bad_b) == VCS_ZCODE_COLLECTIVE_AUTHORITY);
    bad_b = b; bad_b.may_execute = true;
    failures += col_check("f1-belief-reject-may-execute",
        vcs_zcode_belief_validate(&bad_b) == VCS_ZCODE_COLLECTIVE_AUTHORITY);
    bad_b = b; bad_b.may_accept = true;
    failures += col_check("f1-belief-reject-may-accept",
        vcs_zcode_belief_validate(&bad_b) == VCS_ZCODE_COLLECTIVE_AUTHORITY);
    bad_b = b; bad_b.may_schedule = true;
    failures += col_check("f1-belief-reject-may-schedule",
        vcs_zcode_belief_validate(&bad_b) == VCS_ZCODE_COLLECTIVE_AUTHORITY);

    uint8_t bw1[VCS_ZCODE_BELIEF_WIRE_BYTES];
    uint8_t bw2[VCS_ZCODE_BELIEF_WIRE_BYTES];
    uint8_t bad_bw[VCS_ZCODE_BELIEF_WIRE_BYTES];
    failures += col_check("f1-belief-serialize-auth-byte",
        vcs_zcode_belief_serialize(&b, bw1) == VCS_ZCODE_COLLECTIVE_OK &&
        bw1[VCS_ZCODE_BELIEF_WIRE_AUTH_OFFSET] ==
            VCS_ZCODE_COLLECTIVE_AUTH_ADVISORY_ONLY);

    memcpy(bad_bw, bw1, sizeof(bw1));
    bad_bw[VCS_ZCODE_BELIEF_WIRE_AUTH_OFFSET] |=
        VCS_ZCODE_COLLECTIVE_AUTH_MAY_EXECUTE;
    failures += col_check("f1-belief-wire-may-execute-rejected",
        vcs_zcode_belief_parse(bad_bw, sizeof(bad_bw), &bp) ==
            VCS_ZCODE_COLLECTIVE_AUTHORITY);

    memcpy(bad_bw, bw1, sizeof(bw1));
    bad_bw[VCS_ZCODE_BELIEF_WIRE_AUTH_OFFSET] =
        VCS_ZCODE_COLLECTIVE_AUTH_ADVISORY_ONLY |
        VCS_ZCODE_COLLECTIVE_AUTH_MAY_ACCEPT;
    failures += col_check("f1-belief-wire-may-accept-rejected",
        vcs_zcode_belief_parse(bad_bw, sizeof(bad_bw), &bp) ==
            VCS_ZCODE_COLLECTIVE_AUTHORITY);

    memcpy(bad_bw, bw1, sizeof(bw1));
    bad_bw[VCS_ZCODE_BELIEF_WIRE_AUTH_OFFSET] =
        VCS_ZCODE_COLLECTIVE_AUTH_ADVISORY_ONLY |
        VCS_ZCODE_COLLECTIVE_AUTH_MAY_SCHEDULE;
    failures += col_check("f1-belief-wire-may-schedule-rejected",
        vcs_zcode_belief_parse(bad_bw, sizeof(bad_bw), &bp) ==
            VCS_ZCODE_COLLECTIVE_AUTHORITY);

    memcpy(bad_bw, bw1, sizeof(bw1));
    bad_bw[VCS_ZCODE_BELIEF_WIRE_AUTH_OFFSET] = 0u;
    failures += col_check("f1-belief-wire-zero-auth-rejected",
        vcs_zcode_belief_parse(bad_bw, sizeof(bad_bw), &bp) ==
            VCS_ZCODE_COLLECTIVE_AUTHORITY);

    failures += col_check("f1-belief-reserialize-byte-identical",
        vcs_zcode_belief_parse(bw1, sizeof(bw1), &bp) ==
            VCS_ZCODE_COLLECTIVE_OK &&
        col_flags_advisory(bp.advisory_only, bp.may_execute,
                           bp.may_accept, bp.may_schedule) &&
        vcs_zcode_belief_serialize(&bp, bw2) == VCS_ZCODE_COLLECTIVE_OK &&
        memcmp(bw1, bw2, sizeof(bw1)) == 0 &&
        bw2[VCS_ZCODE_BELIEF_WIRE_AUTH_OFFSET] ==
            VCS_ZCODE_COLLECTIVE_AUTH_ADVISORY_ONLY);

    struct vcs_zcode_question_policy_v1 pol, pol_p;
    vcs_zcode_question_policy_init(&pol);
    pol.min_information_gain_bp = 3000u;
    pol.min_decision_value_bp = 4000u;
    pol.max_acquisition_cost_milliunits = 500u;
    uint8_t pw[VCS_ZCODE_QUESTION_POLICY_WIRE_BYTES];
    uint8_t pw2[VCS_ZCODE_QUESTION_POLICY_WIRE_BYTES];
    failures += col_check("f1-policy-wire-auth-and-roundtrip",
        vcs_zcode_question_policy_serialize(&pol, pw) ==
            VCS_ZCODE_COLLECTIVE_OK &&
        pw[VCS_ZCODE_QUESTION_POLICY_WIRE_AUTH_OFFSET] ==
            VCS_ZCODE_COLLECTIVE_AUTH_ADVISORY_ONLY &&
        vcs_zcode_question_policy_parse(pw, sizeof(pw), &pol_p) ==
            VCS_ZCODE_COLLECTIVE_OK &&
        vcs_zcode_question_policy_serialize(&pol_p, pw2) ==
            VCS_ZCODE_COLLECTIVE_OK &&
        memcmp(pw, pw2, sizeof(pw)) == 0);
    pw[VCS_ZCODE_QUESTION_POLICY_WIRE_AUTH_OFFSET] |=
        VCS_ZCODE_COLLECTIVE_AUTH_MAY_SCHEDULE;
    failures += col_check("f1-policy-wire-authority-rejected",
        vcs_zcode_question_policy_parse(pw, sizeof(pw), &pol_p) ==
            VCS_ZCODE_COLLECTIVE_AUTHORITY);
    return failures;
}

/* Falsifier 2: Distinct bases 1000/9000 -> min=1000, max=9000, dissent=1;
 * shared basis -> 1 cluster + correlation_disclosed=1; swapping predictor_id
 * preserves belief root; null digest -> INCOMPLETE, n_eff_bp==0, bss_bp==0. */
static int col_test_f2_belief_dissent_and_digest(void)
{
    int failures = 0;
    uint8_t focus_r[32], subj_r[32], b1[32], b2[32];
    col_fill_root(focus_r, 0x21u);
    col_fill_root(subj_r, 0x22u);
    col_fill_root(b1, 0x23u);
    col_fill_root(b2, 0x24u);

    struct vcs_zcode_forecast_v1 fs[2];
    col_make_forecast(&fs[0], focus_r, subj_r, b1, 1000u, "agent:alpha");
    col_make_forecast(&fs[1], focus_r, subj_r, b2, 9000u, "agent:beta");

    struct vcs_zcode_belief_calibration_digest_v1 dig;
    memcpy(dig.focus_root, focus_r, 32);
    memcpy(dig.subject_root, subj_r, 32);
    dig.n_eff_bp = 20000u;
    dig.bss_bp = 1250;

    struct vcs_zcode_belief_view_v1 v_dist, v_neff, v_null;
    unsigned ok = 1u;
    ok &= (unsigned)(vcs_zcode_belief_project(
        focus_r, subj_r, fs, NULL, 2, &dig, &v_dist) == VCS_ZCODE_COLLECTIVE_OK);
    ok &= (unsigned)(v_dist.status == VCS_ZCODE_BELIEF_COMPLETE);
    ok &= (unsigned)(v_dist.forecast_count == 2u);
    ok &= (unsigned)(v_dist.cluster_count == 2u);
    ok &= (unsigned)(v_dist.min_prob_bp == 1000u);
    ok &= (unsigned)(v_dist.max_prob_bp == 9000u);
    ok &= (unsigned)(v_dist.median_prob_bp == 1000u);
    ok &= (unsigned)(v_dist.dissent == 1u);
    ok &= (unsigned)(v_dist.correlation_disclosed == 0u);
    ok &= (unsigned)(v_dist.n_eff_bp == 20000u);
    ok &= (unsigned)(v_dist.bss_bp == 1250);
    failures += col_check("f2-distinct-bases-dissent", ok != 0u);

    dig.n_eff_bp = 15000u;
    ok = (unsigned)(vcs_zcode_belief_project(
        focus_r, subj_r, fs, NULL, 2, &dig, &v_neff) == VCS_ZCODE_COLLECTIVE_OK);
    ok &= (unsigned)(v_neff.correlation_disclosed == 1u);
    failures += col_check("f2-digest-neff-discloses-correlation", ok != 0u);

    ok = (unsigned)(vcs_zcode_belief_project(
        focus_r, subj_r, fs, NULL, 2, NULL, &v_null) == VCS_ZCODE_COLLECTIVE_OK);
    ok &= (unsigned)(v_null.status == VCS_ZCODE_BELIEF_INCOMPLETE);
    ok &= (unsigned)(v_null.n_eff_bp == 0u);
    ok &= (unsigned)(v_null.bss_bp == 0);
    ok &= (unsigned)(v_null.unresolved_count == 2u);
    failures += col_check("f2-null-digest-incomplete-zero", ok != 0u);
    return failures;
}

static int col_test_f2_belief_clustering(void)
{
    int failures = col_test_f2_belief_dissent_and_digest();
    uint8_t focus_r[32], subj_r[32], b1[32], b2[32];
    col_fill_root(focus_r, 0x21u);
    col_fill_root(subj_r, 0x22u);
    col_fill_root(b1, 0x23u);
    col_fill_root(b2, 0x24u);

    struct vcs_zcode_forecast_v1 fs[2];
    col_make_forecast(&fs[0], focus_r, subj_r, b1, 1000u, "agent:alpha");
    col_make_forecast(&fs[1], focus_r, subj_r, b2, 9000u, "agent:beta");

    struct vcs_zcode_forecast_v1 fs_swap[2] = {fs[0], fs[1]};
    memset(fs_swap[0].predictor_id, 0, sizeof(fs_swap[0].predictor_id));
    memcpy(fs_swap[0].predictor_id, "agent:completely-different-x", 28);
    memset(fs_swap[1].predictor_id, 0, sizeof(fs_swap[1].predictor_id));
    memcpy(fs_swap[1].predictor_id, "agent:completely-different-y", 28);

    struct vcs_zcode_forecast_v1 fs_perm[2] = {fs[1], fs[0]};
    struct vcs_zcode_belief_view_v1 v_null, v_swap, v_perm;
    uint8_t r_base[32], r_swap[32], r_perm[32];
    unsigned ok = 1u;
    ok &= (unsigned)(vcs_zcode_belief_project(
        focus_r, subj_r, fs, NULL, 2, NULL, &v_null) == VCS_ZCODE_COLLECTIVE_OK);
    ok &= (unsigned)(vcs_zcode_belief_project(
        focus_r, subj_r, fs_swap, NULL, 2, NULL, &v_swap) == VCS_ZCODE_COLLECTIVE_OK);
    ok &= (unsigned)(vcs_zcode_belief_project(
        focus_r, subj_r, fs_perm, NULL, 2, NULL, &v_perm) == VCS_ZCODE_COLLECTIVE_OK);
    ok &= (unsigned)(vcs_zcode_belief_root(&v_null, r_base) == VCS_ZCODE_COLLECTIVE_OK);
    ok &= (unsigned)(vcs_zcode_belief_root(&v_swap, r_swap) == VCS_ZCODE_COLLECTIVE_OK);
    ok &= (unsigned)(vcs_zcode_belief_root(&v_perm, r_perm) == VCS_ZCODE_COLLECTIVE_OK);
    ok &= (unsigned)(memcmp(r_base, r_swap, 32) == 0);
    ok &= (unsigned)(memcmp(r_base, r_perm, 32) == 0);
    failures += col_check("f2-predictor-swap-and-perm-preserve-root", ok != 0u);

    struct vcs_zcode_forecast_v1 shared[4];
    col_make_forecast(&shared[0], focus_r, subj_r, b1, 8000u, "agent:a");
    col_make_forecast(&shared[1], focus_r, subj_r, b1, 2000u, "agent:b");
    col_make_forecast(&shared[2], focus_r, subj_r, b1, 6000u, "agent:c");
    col_make_forecast(&shared[3], focus_r, subj_r, b1, 4000u, "agent:d");
    struct vcs_zcode_belief_view_v1 v_shared;
    ok = (unsigned)(vcs_zcode_belief_project(
        focus_r, subj_r, shared, NULL, 4, NULL, &v_shared) == VCS_ZCODE_COLLECTIVE_OK);
    ok &= (unsigned)(v_shared.cluster_count == 1u);
    ok &= (unsigned)(v_shared.forecast_count == 4u);
    ok &= (unsigned)(v_shared.correlation_disclosed == 1u);
    ok &= (unsigned)(v_shared.median_prob_bp == 4000u);
    ok &= (unsigned)(v_shared.min_prob_bp == 4000u);
    ok &= (unsigned)(v_shared.max_prob_bp == 4000u);
    ok &= (unsigned)(v_shared.dissent == 0u);
    failures += col_check("f2-shared-basis-one-cluster-lower-median", ok != 0u);

    struct vcs_zcode_forecast_v1 bound[2];
    struct vcs_zcode_belief_view_v1 v_eq, v_gt;
    col_make_forecast(&bound[0], focus_r, subj_r, b1, 4000u, "agent:a");
    col_make_forecast(&bound[1], focus_r, subj_r, b2, 6000u, "agent:b");
    ok = (unsigned)(vcs_zcode_belief_project(
        focus_r, subj_r, bound, NULL, 2, NULL, &v_eq) == VCS_ZCODE_COLLECTIVE_OK);
    ok &= (unsigned)(v_eq.dissent == 0u);
    failures += col_check("f2-dissent-boundary-2000-false", ok != 0u);
    bound[1].prob_bp = 6001u;
    ok = (unsigned)(vcs_zcode_belief_project(
        focus_r, subj_r, bound, NULL, 2, NULL, &v_gt) == VCS_ZCODE_COLLECTIVE_OK);
    ok &= (unsigned)(v_gt.dissent == 1u);
    failures += col_check("f2-dissent-boundary-2001-true", ok != 0u);
    return failures;
}

/* Falsifier 3: Invalid CLASSIFY/SELECT/COMPARE/PREDICT shapes -> SHAPE/BINDING;
 * zero evidence root -> ROOT_ZERO; story step / evidence binding checks. */
static int col_test_f3_question_shapes(void)
{
    int failures = 0;
    struct zcl_story_event_v1 events[7];
    struct zcl_story_graph_v1 graph;
    col_make_story(events, &graph, 5u, 0x30u); /* steps 1..5 observed */

    struct vcs_zcode_focus_v1 focus;
    col_make_focus(&focus, &graph, 0x30u);
    struct vcs_zcode_heuristic_v1 h;
    col_make_heuristic(&h, &focus, 0x41u, 0x42u);
    struct vcs_zcode_attention_bid_v1 bid;
    col_make_bid(&bid, &focus, &h, 6000u, 7000u, 100u,
                 VCS_ZCODE_ATTENTION_METRIC_REQUIRED, 0x45u);

    struct vcs_zcode_question_policy_v1 pol;
    vcs_zcode_question_policy_init(&pol);
    pol.min_information_gain_bp = 2000u;
    pol.min_decision_value_bp = 2000u;
    pol.max_acquisition_cost_milliunits = 500u;

    struct vcs_zcode_question_input_v1 in;
    struct vcs_zcode_question_v1 q;
    struct vcs_zcode_forecast_v1 f;

    col_make_question_input(&in, &focus, &graph, &bid, NULL,
                            VCS_ZCODE_QUESTION_CLASSIFY, 1u, 5u, 0x10u);
    failures += col_check("f3-classify-1-option-shape",
        vcs_zcode_question_project(&in, &pol, NULL, 0, &q) ==
            VCS_ZCODE_COLLECTIVE_SHAPE);

    col_make_question_input(&in, &focus, &graph, &bid, NULL,
                            VCS_ZCODE_QUESTION_SELECT, 0u, 5u, 0x11u);
    failures += col_check("f3-select-0-option-shape",
        vcs_zcode_question_project(&in, &pol, NULL, 0, &q) ==
            VCS_ZCODE_COLLECTIVE_SHAPE);

    col_make_question_input(&in, &focus, &graph, &bid, NULL,
                            VCS_ZCODE_QUESTION_COMPARE, 3u, 5u, 0x12u);
    failures += col_check("f3-compare-3-option-shape",
        vcs_zcode_question_project(&in, &pol, NULL, 0, &q) ==
            VCS_ZCODE_COLLECTIVE_SHAPE);

    col_make_question_input(&in, &focus, &graph, &bid, &f,
                            VCS_ZCODE_QUESTION_PREDICT, 2u, 5u, 0x13u);
    failures += col_check("f3-predict-nonzero-options-shape",
        vcs_zcode_question_project(&in, &pol, NULL, 0, &q) ==
            VCS_ZCODE_COLLECTIVE_SHAPE);

    col_make_question_input(&in, &focus, &graph, &bid, NULL,
                            VCS_ZCODE_QUESTION_PREDICT, 0u, 5u, 0x14u);
    failures += col_check("f3-predict-missing-forecast-binding",
        vcs_zcode_question_project(&in, &pol, NULL, 0, &q) ==
            VCS_ZCODE_COLLECTIVE_BINDING);

    col_make_question_input(&in, &focus, &graph, &bid, &f,
                            VCS_ZCODE_QUESTION_PREDICT, 0u, 5u, 0x15u);
    f.forecast_kind = VCS_ZCODE_FORECAST_RANK_BEST;
    failures += col_check("f3-predict-nonbinary-forecast-shape",
        vcs_zcode_question_project(&in, &pol, NULL, 0, &q) ==
            VCS_ZCODE_COLLECTIVE_SHAPE);

    col_make_question_input(&in, &focus, &graph, &bid, NULL,
                            VCS_ZCODE_QUESTION_COMPARE, 2u, 5u, 0x16u);
    memset(in.evidence_root, 0, 32);
    failures += col_check("f3-zero-evidence-root-zero",
        vcs_zcode_question_project(&in, &pol, NULL, 0, &q) ==
            VCS_ZCODE_COLLECTIVE_ROOT_ZERO);

    col_make_question_input(&in, &focus, &graph, &bid, NULL,
                            VCS_ZCODE_QUESTION_COMPARE, 2u, 5u, 0x17u);
    in.target_story_step = 6u; /* step 6 not in 5-event story observed_mask */
    failures += col_check("f3-unobserved-story-step-binding",
        vcs_zcode_question_project(&in, &pol, NULL, 0, &q) ==
            VCS_ZCODE_COLLECTIVE_BINDING);

    col_make_question_input(&in, &focus, &graph, &bid, NULL,
                            VCS_ZCODE_QUESTION_COMPARE, 2u, 5u, 0x18u);
    in.evidence_root[0] ^= 0xffu;
    failures += col_check("f3-mismatched-story-evidence-binding",
        vcs_zcode_question_project(&in, &pol, NULL, 0, &q) ==
            VCS_ZCODE_COLLECTIVE_BINDING);
    return failures;
}

/* Falsifier 4: Policy pass -> WORTH; cost 0 with clear COST bit -> INSUFFICIENT;
 * +1 milliunit over max -> NOT_WORTH; matching RETAINED KNOWLEDGE -> ALREADY_KNOWN. */
static int col_test_f4_question_policy_and_knowledge(void)
{
    int failures = 0;
    struct zcl_story_event_v1 events[7];
    struct zcl_story_graph_v1 graph;
    col_make_story(events, &graph, 7u, 0x40u);

    struct vcs_zcode_focus_v1 focus;
    col_make_focus(&focus, &graph, 0x40u);
    struct vcs_zcode_heuristic_v1 h;
    col_make_heuristic(&h, &focus, 0x77u, 0x78u);

    struct vcs_zcode_question_policy_v1 pol;
    vcs_zcode_question_policy_init(&pol);
    pol.min_information_gain_bp = 5000u;
    pol.min_decision_value_bp = 6000u;
    pol.max_acquisition_cost_milliunits = 1000u;

    struct vcs_zcode_attention_bid_v1 bid_worth, bid_nocost, bid_over;
    col_make_bid(&bid_worth, &focus, &h, 5000u, 6000u, 1000u,
                 VCS_ZCODE_ATTENTION_METRIC_REQUIRED, 0x45u);
    col_make_bid(&bid_nocost, &focus, &h, 8000u, 8000u, 0u,
                 (uint16_t)(VCS_ZCODE_ATTENTION_METRIC_REQUIRED &
                            ~VCS_ZCODE_ATTENTION_METRIC_COST), 0x46u);
    col_make_bid(&bid_over, &focus, &h, 8000u, 8000u, 1001u,
                 VCS_ZCODE_ATTENTION_METRIC_REQUIRED, 0x47u);

    struct vcs_zcode_question_input_v1 in;
    struct vcs_zcode_question_v1 q;

    col_make_question_input(&in, &focus, &graph, &bid_worth, NULL,
                            VCS_ZCODE_QUESTION_CLASSIFY, 3u, 5u, 0x50u);
    memcpy(in.applicability_root, h.applicability_root, 32);
    failures += col_check("f4-policy-pass-worth",
        vcs_zcode_question_project(&in, &pol, NULL, 0, &q) ==
            VCS_ZCODE_COLLECTIVE_OK &&
        q.verdict == VCS_ZCODE_QUESTION_WORTH);

    col_make_question_input(&in, &focus, &graph, &bid_nocost, NULL,
                            VCS_ZCODE_QUESTION_CLASSIFY, 3u, 5u, 0x51u);
    failures += col_check("f4-cost-zero-clear-bit-insufficient",
        vcs_zcode_question_project(&in, &pol, NULL, 0, &q) ==
            VCS_ZCODE_COLLECTIVE_OK &&
        q.verdict == VCS_ZCODE_QUESTION_INSUFFICIENT &&
        q.expected_cost_milliunits == 0u);

    col_make_question_input(&in, &focus, &graph, &bid_over, NULL,
                            VCS_ZCODE_QUESTION_CLASSIFY, 3u, 5u, 0x52u);
    failures += col_check("f4-cost-plus-one-not-worth",
        vcs_zcode_question_project(&in, &pol, NULL, 0, &q) ==
            VCS_ZCODE_COLLECTIVE_OK &&
        q.verdict == VCS_ZCODE_QUESTION_NOT_WORTH);

    /* Project a reusable RETAINED KNOWLEDGE card with same applicability_root. */
    struct vcs_zcode_science_statement_v1 st;
    struct vcs_zcode_science_relation_set_v1 rel;
    col_make_statement(&st, &rel, VCS_ZCODE_SCIENCE_PROFILE_RESULT,
                       VCS_ZCODE_SCIENCE_RELATION_SUPPORT, 0x60u);
    struct vcs_zcode_knowledge_record_v1 rec;
    memset(&rec, 0, sizeof(rec));
    rec.heuristic = &h;
    rec.statement = &st;
    rec.relations = &rel;
    rec.lesson_relevant = true;
    rec.replication_qualified = true;
    rec.lifecycle_status = VCS_ZCODE_HEURISTIC_LIFECYCLE_RETAINED;

    struct vcs_zcode_knowledge_view_v1 kview;
    struct vcs_zcode_knowledge_card_v1 kcards[4];
    size_t kcount = 0;
    failures += col_check("f4-knowledge-retained-card-projected",
        vcs_zcode_knowledge_project(&focus, NULL, &rec, 1, &kview,
                                    kcards, 4, &kcount) ==
            VCS_ZCODE_COLLECTIVE_OK &&
        kcount == 1u && kcards[0].reusable);

    col_make_question_input(&in, &focus, &graph, &bid_worth, NULL,
                            VCS_ZCODE_QUESTION_CLASSIFY, 3u, 5u, 0x50u);
    memcpy(in.applicability_root, h.applicability_root, 32);
    failures += col_check("f4-retained-knowledge-overrides-already-known",
        vcs_zcode_question_project(&in, &pol, kcards, kcount, &q) ==
            VCS_ZCODE_COLLECTIVE_OK &&
        q.verdict == VCS_ZCODE_QUESTION_ALREADY_KNOWN);

    /* Non-reusable/invalidated card does not trigger ALREADY_KNOWN. */
    kcards[0].reusable = false;
    kcards[0].invalidated = true;
    failures += col_check("f4-invalidated-knowledge-stays-worth",
        vcs_zcode_question_project(&in, &pol, kcards, kcount, &q) ==
            VCS_ZCODE_COLLECTIVE_OK &&
        q.verdict == VCS_ZCODE_QUESTION_WORTH);
    return failures;
}

/* Falsifier 6: RETAINED+SUPPORT+replication_qualified -> reusable_count==1;
 * RETRACTION or RETIRED -> reusable_count==0, invalidated_count==1;
 * task/source mismatch excluded; row order preserves knowledge root. */
static int col_test_f6_knowledge_wire(
    const struct vcs_zcode_knowledge_view_v1 *v_fwd,
    const struct vcs_zcode_knowledge_card_v1 *card0)
{
    int failures = 0;
    uint8_t kw1[VCS_ZCODE_KNOWLEDGE_VIEW_WIRE_BYTES];
    uint8_t kw2[VCS_ZCODE_KNOWLEDGE_VIEW_WIRE_BYTES];
    uint8_t kcw1[VCS_ZCODE_KNOWLEDGE_CARD_WIRE_BYTES];
    uint8_t kcw2[VCS_ZCODE_KNOWLEDGE_CARD_WIRE_BYTES];
    struct vcs_zcode_knowledge_view_v1 kv_p;
    struct vcs_zcode_knowledge_card_v1 kc_p;
    unsigned ok = 1u;
    ok &= (unsigned)(vcs_zcode_knowledge_view_serialize(v_fwd, kw1) ==
                     VCS_ZCODE_COLLECTIVE_OK);
    ok &= (unsigned)(kw1[VCS_ZCODE_KNOWLEDGE_VIEW_WIRE_AUTH_OFFSET] ==
                     VCS_ZCODE_COLLECTIVE_AUTH_ADVISORY_ONLY);
    ok &= (unsigned)(vcs_zcode_knowledge_view_parse(kw1, sizeof(kw1), &kv_p) ==
                     VCS_ZCODE_COLLECTIVE_OK);
    ok &= (unsigned)(vcs_zcode_knowledge_view_serialize(&kv_p, kw2) ==
                     VCS_ZCODE_COLLECTIVE_OK);
    ok &= (unsigned)(memcmp(kw1, kw2, sizeof(kw1)) == 0);
    ok &= (unsigned)(vcs_zcode_knowledge_card_serialize(card0, kcw1) ==
                     VCS_ZCODE_COLLECTIVE_OK);
    ok &= (unsigned)(kcw1[VCS_ZCODE_KNOWLEDGE_CARD_WIRE_AUTH_OFFSET] ==
                     VCS_ZCODE_COLLECTIVE_AUTH_ADVISORY_ONLY);
    ok &= (unsigned)(vcs_zcode_knowledge_card_parse(
        kcw1, sizeof(kcw1), &kc_p) == VCS_ZCODE_COLLECTIVE_OK);
    ok &= (unsigned)(vcs_zcode_knowledge_card_serialize(&kc_p, kcw2) ==
                     VCS_ZCODE_COLLECTIVE_OK);
    ok &= (unsigned)(memcmp(kcw1, kcw2, sizeof(kcw1)) == 0);
    failures += col_check("f6-knowledge-view-and-card-wire-roundtrip", ok != 0u);

    kw1[VCS_ZCODE_KNOWLEDGE_VIEW_WIRE_AUTH_OFFSET] |=
        VCS_ZCODE_COLLECTIVE_AUTH_MAY_ACCEPT;
    kcw1[VCS_ZCODE_KNOWLEDGE_CARD_WIRE_AUTH_OFFSET] |=
        VCS_ZCODE_COLLECTIVE_AUTH_MAY_EXECUTE;
    ok = (unsigned)(vcs_zcode_knowledge_view_parse(kw1, sizeof(kw1), &kv_p) ==
                    VCS_ZCODE_COLLECTIVE_AUTHORITY);
    ok &= (unsigned)(vcs_zcode_knowledge_card_parse(
        kcw1, sizeof(kcw1), &kc_p) == VCS_ZCODE_COLLECTIVE_AUTHORITY);
    failures += col_check("f6-knowledge-wire-authority-rejected", ok != 0u);
    return failures;
}

static int col_test_f6_knowledge_view(void)
{
    int failures = 0;
    struct zcl_story_event_v1 events[7];
    struct zcl_story_graph_v1 graph;
    col_make_story(events, &graph, 7u, 0x60u);

    struct vcs_zcode_focus_v1 focus;
    col_make_focus(&focus, &graph, 0x60u);

    struct vcs_zcode_heuristic_v1 h_ok, h_ret, h_retract, h_conflict, h_other;
    col_make_heuristic(&h_ok, &focus, 0x81u, 0x91u);
    col_make_heuristic(&h_ret, &focus, 0x82u, 0x92u);
    col_make_heuristic(&h_retract, &focus, 0x83u, 0x93u);
    col_make_heuristic(&h_conflict, &focus, 0x84u, 0x94u);
    col_make_heuristic(&h_other, &focus, 0x85u, 0x95u);
    h_other.task_root[0] ^= 0xffu;

    struct vcs_zcode_science_statement_v1 s_sup, s_ret, s_retract, s_conf, s_oth;
    struct vcs_zcode_science_relation_set_v1 r_sup, r_ret, r_retract, r_conf, r_oth;
    col_make_statement(&s_sup, &r_sup, VCS_ZCODE_SCIENCE_PROFILE_RESULT,
                       VCS_ZCODE_SCIENCE_RELATION_SUPPORT, 0xa1u);
    col_make_statement(&s_ret, &r_ret, VCS_ZCODE_SCIENCE_PROFILE_RESULT,
                       VCS_ZCODE_SCIENCE_RELATION_SUPPORT, 0xa2u);
    col_make_statement(&s_retract, &r_retract,
                       VCS_ZCODE_SCIENCE_PROFILE_RETRACTION,
                       VCS_ZCODE_SCIENCE_RELATION_RETRACTION, 0xa3u);
    col_make_statement(&s_conf, &r_conf,
                       VCS_ZCODE_SCIENCE_PROFILE_COUNTEREVIDENCE,
                       VCS_ZCODE_SCIENCE_RELATION_CONFLICT, 0xa4u);
    col_make_statement(&s_oth, &r_oth, VCS_ZCODE_SCIENCE_PROFILE_RESULT,
                       VCS_ZCODE_SCIENCE_RELATION_SUPPORT, 0xa5u);

    struct vcs_zcode_knowledge_record_v1 rec_ok = {
        .heuristic = &h_ok, .statement = &s_sup, .relations = &r_sup,
        .lesson_relevant = true, .replication_qualified = true,
        .lifecycle_status = VCS_ZCODE_HEURISTIC_LIFECYCLE_RETAINED,
    };
    struct vcs_zcode_knowledge_record_v1 rec_retired = {
        .heuristic = &h_ret, .statement = &s_ret, .relations = &r_ret,
        .lesson_relevant = true, .replication_qualified = true,
        .lifecycle_status = VCS_ZCODE_HEURISTIC_LIFECYCLE_RETIRED,
    };
    struct vcs_zcode_knowledge_record_v1 rec_retract = {
        .heuristic = &h_retract, .statement = &s_retract, .relations = &r_retract,
        .lesson_relevant = true, .replication_qualified = true,
        .lifecycle_status = VCS_ZCODE_HEURISTIC_LIFECYCLE_RETAINED,
    };
    struct vcs_zcode_knowledge_record_v1 rec_conflict = {
        .heuristic = &h_conflict, .statement = &s_conf, .relations = &r_conf,
        .lesson_relevant = true, .replication_qualified = true,
        .lifecycle_status = VCS_ZCODE_HEURISTIC_LIFECYCLE_RETAINED,
    };
    struct vcs_zcode_knowledge_record_v1 rec_other = {
        .heuristic = &h_other, .statement = &s_oth, .relations = &r_oth,
        .lesson_relevant = true, .replication_qualified = true,
        .lifecycle_status = VCS_ZCODE_HEURISTIC_LIFECYCLE_RETAINED,
    };

    struct vcs_zcode_knowledge_view_v1 v, v_fwd, v_rev;
    struct vcs_zcode_knowledge_card_v1 cards[8];
    size_t n = 0;

    unsigned ok = (unsigned)(vcs_zcode_knowledge_project(
        &focus, NULL, &rec_ok, 1, &v, cards, 8, &n) == VCS_ZCODE_COLLECTIVE_OK);
    ok &= (unsigned)(v.reusable_count == 1u);
    ok &= (unsigned)(v.invalidated_count == 0u);
    ok &= (unsigned)(n == 1u);
    ok &= (unsigned)(cards[0].reusable);
    ok &= (unsigned)(!cards[0].invalidated);
    failures += col_check("f6-retained-support-replicated-reusable", ok != 0u);

    ok = (unsigned)(vcs_zcode_knowledge_project(
        &focus, NULL, &rec_retired, 1, &v, cards, 8, &n) == VCS_ZCODE_COLLECTIVE_OK);
    ok &= (unsigned)(v.reusable_count == 0u && v.invalidated_count == 1u);
    failures += col_check("f6-retired-invalidated", ok != 0u);

    ok = (unsigned)(vcs_zcode_knowledge_project(
        &focus, NULL, &rec_retract, 1, &v, cards, 8, &n) == VCS_ZCODE_COLLECTIVE_OK);
    ok &= (unsigned)(v.reusable_count == 0u && v.invalidated_count == 1u);
    failures += col_check("f6-retraction-invalidated", ok != 0u);

    ok = (unsigned)(vcs_zcode_knowledge_project(
        &focus, NULL, &rec_conflict, 1, &v, cards, 8, &n) == VCS_ZCODE_COLLECTIVE_OK);
    ok &= (unsigned)(v.reusable_count == 0u && v.invalidated_count == 1u);
    failures += col_check("f6-conflict-invalidated", ok != 0u);

    ok = (unsigned)(vcs_zcode_knowledge_project(
        &focus, NULL, &rec_other, 1, &v, cards, 8, &n) == VCS_ZCODE_COLLECTIVE_OK);
    ok &= (unsigned)(v.matched_count == 0u);
    ok &= (unsigned)(v.excluded_count == 1u);
    ok &= (unsigned)(v.reusable_count == 0u);
    ok &= (unsigned)(v.invalidated_count == 0u);
    failures += col_check("f6-task-mismatch-excluded", ok != 0u);

    struct vcs_zcode_knowledge_record_v1 fwd[5] = {
        rec_ok, rec_retired, rec_retract, rec_conflict, rec_other
    };
    struct vcs_zcode_knowledge_record_v1 rev[5] = {
        rec_other, rec_conflict, rec_retract, rec_retired, rec_ok
    };
    uint8_t rf[32], rr[32];
    ok = (unsigned)(vcs_zcode_knowledge_project(
        &focus, NULL, fwd, 5, &v_fwd, cards, 8, &n) == VCS_ZCODE_COLLECTIVE_OK);
    ok &= (unsigned)(vcs_zcode_knowledge_project(
        &focus, NULL, rev, 5, &v_rev, NULL, 0, NULL) == VCS_ZCODE_COLLECTIVE_OK);
    ok &= (unsigned)(n == 4u);
    ok &= (unsigned)(v_fwd.matched_count == 4u);
    ok &= (unsigned)(v_fwd.reusable_count == 1u);
    ok &= (unsigned)(v_fwd.invalidated_count == 3u);
    ok &= (unsigned)(v_fwd.excluded_count == 1u);
    ok &= (unsigned)(vcs_zcode_knowledge_view_root(&v_fwd, rf) == VCS_ZCODE_COLLECTIVE_OK);
    ok &= (unsigned)(vcs_zcode_knowledge_view_root(&v_rev, rr) == VCS_ZCODE_COLLECTIVE_OK);
    ok &= (unsigned)(memcmp(rf, rr, 32) == 0);
    failures += col_check("f6-row-order-preserves-knowledge-root", ok != 0u);
    failures += col_test_f6_knowledge_wire(&v_fwd, &cards[0]);
    return failures;
}

/* Falsifiers 5 & 7: 20-question pilot, 21st -> CAPACITY + returned_count==0,
 * permutation invariance, pinned wire lengths, pinned SHA3 root, roundtrip,
 * and zero CAS writes on repeated projection. */
static int col_test_f7_wire_and_nocas(
    const struct vcs_zcode_question_pilot_v1 *pilot,
    const struct vcs_zcode_question_v1 *q0,
    const uint8_t p_root1[32],
    const struct vcs_zcode_question_input_v1 *inputs,
    const struct vcs_zcode_question_policy_v1 *pol)
{
    int failures = 0;
    struct vcs_zcode_question_pilot_v1 pilot_parsed, pilot_rep;
    struct vcs_zcode_question_v1 q_parsed;
    uint8_t pw1[VCS_ZCODE_QUESTION_PILOT_WIRE_BYTES];
    uint8_t pw2[VCS_ZCODE_QUESTION_PILOT_WIRE_BYTES];
    uint8_t qw1[VCS_ZCODE_QUESTION_WIRE_BYTES];
    uint8_t qw2[VCS_ZCODE_QUESTION_WIRE_BYTES];
    unsigned ok = 1u;
    ok &= (unsigned)(vcs_zcode_question_pilot_serialize(pilot, pw1) ==
                     VCS_ZCODE_COLLECTIVE_OK);
    ok &= (unsigned)(vcs_zcode_question_pilot_parse(
        pw1, sizeof(pw1), &pilot_parsed) == VCS_ZCODE_COLLECTIVE_OK);
    ok &= (unsigned)(vcs_zcode_question_pilot_serialize(&pilot_parsed, pw2) ==
                     VCS_ZCODE_COLLECTIVE_OK);
    ok &= (unsigned)(memcmp(pw1, pw2, sizeof(pw1)) == 0);
    ok &= (unsigned)(vcs_zcode_question_serialize(q0, qw1) ==
                     VCS_ZCODE_COLLECTIVE_OK);
    ok &= (unsigned)(vcs_zcode_question_parse(qw1, sizeof(qw1), &q_parsed) ==
                     VCS_ZCODE_COLLECTIVE_OK);
    ok &= (unsigned)(vcs_zcode_question_serialize(&q_parsed, qw2) ==
                     VCS_ZCODE_COLLECTIVE_OK);
    ok &= (unsigned)(memcmp(qw1, qw2, sizeof(qw1)) == 0);
    ok &= (unsigned)(memcmp(q0, &q_parsed, sizeof(q_parsed)) == 0);
    failures += col_check("f7-pilot-and-question-roundtrip", ok != 0u);

    qw1[VCS_ZCODE_QUESTION_WIRE_AUTH_OFFSET] |=
        VCS_ZCODE_COLLECTIVE_AUTH_MAY_EXECUTE;
    pw1[VCS_ZCODE_QUESTION_PILOT_WIRE_AUTH_OFFSET] |=
        VCS_ZCODE_COLLECTIVE_AUTH_MAY_SCHEDULE;
    ok = (unsigned)(vcs_zcode_question_parse(qw1, sizeof(qw1), &q_parsed) ==
                    VCS_ZCODE_COLLECTIVE_AUTHORITY);
    ok &= (unsigned)(vcs_zcode_question_pilot_parse(
        pw1, sizeof(pw1), &pilot_parsed) == VCS_ZCODE_COLLECTIVE_AUTHORITY);
    failures += col_check("f7-question-and-pilot-wire-authority-rejected",
                          ok != 0u);

    char hex[65];
    zcl_hex_encode(p_root1, 32, hex);
    static const char expected_pilot_hex[] =
        "8f0e3952733a49ae96f96c84b0e7118e3a4ce692935d0408e5f0f1fa4b2d4a5e";
    failures += col_check("f7-pinned-pilot-20-sha3-root",
                          strcmp(hex, expected_pilot_hex) == 0);

    char ws[512];
    test_make_tmpdir(ws, sizeof(ws), "zcode_collective_nocas", "proj");
    char cas_dir[600];
    snprintf(cas_dir, sizeof(cas_dir), "%s/.zcode", ws);
    struct stat st_before, st_after;
    bool before_absent = (stat(cas_dir, &st_before) != 0);
    for (int rep = 0; rep < 3; rep++) {
        (void)vcs_zcode_question_pilot_project(inputs, 20u, pol, NULL, 0,
                                               &pilot_rep, NULL);
    }
    bool after_absent = (stat(cas_dir, &st_after) != 0);
    (void)test_rm_rf_recursive(ws);
    failures += col_check("f7-zero-cas-writes-on-repeated-projection",
                          before_absent && after_absent);
    return failures;
}

static int col_test_f5_f7_pilot_and_pins(void)
{
    int failures = 0;
    unsigned pin_ok = (unsigned)(VCS_ZCODE_BELIEF_WIRE_BYTES == 132u);
    pin_ok &= (unsigned)(VCS_ZCODE_QUESTION_POLICY_WIRE_BYTES == 24u);
    pin_ok &= (unsigned)(VCS_ZCODE_QUESTION_WIRE_BYTES == 512u);
    pin_ok &= (unsigned)(VCS_ZCODE_QUESTION_PILOT_WIRE_BYTES == 696u);
    pin_ok &= (unsigned)(VCS_ZCODE_KNOWLEDGE_CARD_WIRE_BYTES == 176u);
    pin_ok &= (unsigned)(VCS_ZCODE_KNOWLEDGE_VIEW_WIRE_BYTES == 148u);
    pin_ok &= (unsigned)(VCS_ZCODE_QUESTION_PILOT_MAX == 20u);
    failures += col_check("f7-pinned-wire-lengths", pin_ok != 0u);

    struct zcl_story_event_v1 events[7];
    struct zcl_story_graph_v1 graph;
    col_make_story(events, &graph, 7u, 0x10u);

    struct vcs_zcode_focus_v1 focus;
    col_make_focus(&focus, &graph, 0x10u);

    struct vcs_zcode_question_policy_v1 pol;
    vcs_zcode_question_policy_init(&pol);
    pol.min_information_gain_bp = 4000u;
    pol.min_decision_value_bp = 5000u;
    pol.max_acquisition_cost_milliunits = 1000u;

    struct vcs_zcode_heuristic_v1 hs[21];
    struct vcs_zcode_attention_bid_v1 bids[21];
    struct vcs_zcode_forecast_v1 forecasts[21];
    struct vcs_zcode_question_input_v1 inputs[21];
    for (size_t i = 0; i < 21u; i++) {
        uint8_t kind = (uint8_t)((i % 4u) + 1u);
        uint8_t opt_n = kind == VCS_ZCODE_QUESTION_PREDICT ? 0u
            : (kind == VCS_ZCODE_QUESTION_COMPARE ? 2u : (uint8_t)(2u + (i % 5u)));
        uint8_t step = (uint8_t)((i % 7u) + 1u);
        col_make_heuristic(&hs[i], &focus, (uint8_t)(0x20u + i),
                           (uint8_t)(0x40u + i));
        uint16_t obs = (i == 18u)
            ? (uint16_t)(VCS_ZCODE_ATTENTION_METRIC_REQUIRED &
                         ~VCS_ZCODE_ATTENTION_METRIC_COST)
            : VCS_ZCODE_ATTENTION_METRIC_REQUIRED;
        uint64_t cost = (i == 19u) ? 1001u : (uint64_t)(100u + i * 25u);
        col_make_bid(&bids[i], &focus, &hs[i], 6000u, 7000u, cost, obs,
                     (uint8_t)(0x80u + i));
        col_make_question_input(&inputs[i], &focus, &graph, &bids[i],
                                &forecasts[i], kind, opt_n, step,
                                (uint8_t)(0x10u + i));
    }

    struct vcs_zcode_question_pilot_v1 pilot, pilot_rev, pilot_over;
    struct vcs_zcode_question_v1 qout[VCS_ZCODE_QUESTION_PILOT_MAX];
    unsigned ok = (unsigned)(vcs_zcode_question_pilot_project(
        inputs, 20u, &pol, NULL, 0, &pilot, qout) == VCS_ZCODE_COLLECTIVE_OK);
    ok &= (unsigned)(pilot.returned_count == 20u);
    ok &= (unsigned)(pilot.worth_count == 18u);
    ok &= (unsigned)(pilot.insufficient_count == 1u);
    ok &= (unsigned)(pilot.not_worth_count == 1u);
    ok &= (unsigned)(pilot.already_known_count == 0u);
    failures += col_check("f5-pilot-20-questions-ok", ok != 0u);

    ok = (unsigned)(vcs_zcode_question_pilot_project(
        inputs, 21u, &pol, NULL, 0, &pilot_over, NULL) ==
        VCS_ZCODE_COLLECTIVE_CAPACITY);
    ok &= (unsigned)(pilot_over.returned_count == 0u);
    failures += col_check("f5-pilot-21-capacity-zero-returned", ok != 0u);

    struct vcs_zcode_question_input_v1 rev_inputs[20];
    for (size_t i = 0; i < 20u; i++) rev_inputs[i] = inputs[19u - i];
    uint8_t p_root1[32], p_root2[32];
    ok = (unsigned)(vcs_zcode_question_pilot_project(
        rev_inputs, 20u, &pol, NULL, 0, &pilot_rev, NULL) ==
        VCS_ZCODE_COLLECTIVE_OK);
    ok &= (unsigned)(vcs_zcode_question_pilot_root(&pilot, p_root1) ==
                     VCS_ZCODE_COLLECTIVE_OK);
    ok &= (unsigned)(vcs_zcode_question_pilot_root(&pilot_rev, p_root2) ==
                     VCS_ZCODE_COLLECTIVE_OK);
    ok &= (unsigned)(memcmp(p_root1, p_root2, 32) == 0);
    ok &= (unsigned)(memcmp(pilot.question_roots, pilot_rev.question_roots,
                            sizeof(pilot.question_roots)) == 0);
    failures += col_check("f5-pilot-permutation-preserves-roots", ok != 0u);
    failures += col_test_f7_wire_and_nocas(&pilot, &qout[0], p_root1,
                                           inputs, &pol);
    return failures;
}

/* Regression suite for reviewer findings: alias/overflow guards, bad-length
 * parse aliasing, partial-bid INSUFFICIENT & structural validation, and forged
 * WORTH/NOT_WORTH/INSUFFICIENT wire rejection. */
static int col_test_f8_alias_and_overflow(void)
{
    int failures = 0;
    uint8_t focus_r[32], subj_r[32], basis_r[32];
    col_fill_root(focus_r, 0x31u);
    col_fill_root(subj_r, 0x32u);
    col_fill_root(basis_r, 0x33u);

    struct vcs_zcode_forecast_v1 f;
    col_make_forecast(&f, focus_r, subj_r, basis_r, 5000u, "agent:neon/1");

    /* Bad-length parse alias must not clobber aliased wire buffer. */
    union {
        struct vcs_zcode_belief_view_v1 view;
        uint8_t wire[VCS_ZCODE_BELIEF_WIRE_BYTES];
    } alias_parse;
    memset(&alias_parse, 0x5a, sizeof(alias_parse));
    uint8_t sentinel[VCS_ZCODE_BELIEF_WIRE_BYTES];
    memset(sentinel, 0x5a, sizeof(sentinel));
    unsigned ok = (unsigned)(vcs_zcode_belief_parse(
        alias_parse.wire, VCS_ZCODE_BELIEF_WIRE_BYTES - 1u,
        &alias_parse.view) == VCS_ZCODE_COLLECTIVE_ALIAS);
    ok &= (unsigned)(memcmp(alias_parse.wire, sentinel, sizeof(sentinel)) == 0);
    failures += col_check("f8-parse-bad-len-alias-unclobbered", ok != 0u);

    /* Belief outcomes alias & overflow-huge forecast_count. */
    union {
        struct vcs_zcode_belief_view_v1 view;
        struct vcs_zcode_forecast_outcome_v1 outc;
    } b_alias;
    memset(&b_alias, 0x3c, sizeof(b_alias));
    uint8_t b_snap[sizeof(b_alias)];
    memcpy(b_snap, &b_alias, sizeof(b_alias));
    ok = (unsigned)(vcs_zcode_belief_project(
        focus_r, subj_r, &f, &b_alias.outc, 1u, NULL, &b_alias.view) ==
        VCS_ZCODE_COLLECTIVE_ALIAS);
    ok &= (unsigned)(memcmp(&b_alias, b_snap, sizeof(b_alias)) == 0);
    failures += col_check("f8-belief-outcomes-alias-unclobbered", ok != 0u);

    size_t huge_f = SIZE_MAX / sizeof(struct vcs_zcode_forecast_v1) + 1u;
    struct vcs_zcode_belief_view_v1 b_ovf;
    failures += col_check("f8-belief-huge-count-capacity",
        vcs_zcode_belief_project(focus_r, subj_r, &f, NULL, huge_f, NULL,
                                 &b_ovf) == VCS_ZCODE_COLLECTIVE_CAPACITY);

    /* Question, pilot, and knowledge alias + overflow guards. */
    struct zcl_story_event_v1 events[7];
    struct zcl_story_graph_v1 graph;
    col_make_story(events, &graph, 7u, 0x70u);
    struct vcs_zcode_focus_v1 focus;
    col_make_focus(&focus, &graph, 0x70u);
    struct vcs_zcode_heuristic_v1 h;
    col_make_heuristic(&h, &focus, 0x71u, 0x72u);
    struct vcs_zcode_attention_bid_v1 bid;
    col_make_bid(&bid, &focus, &h, 6000u, 7000u, 100u,
                 VCS_ZCODE_ATTENTION_METRIC_REQUIRED, 0x73u);
    struct vcs_zcode_question_policy_v1 pol;
    vcs_zcode_question_policy_init(&pol);
    struct vcs_zcode_question_input_v1 qin;
    col_make_question_input(&qin, &focus, &graph, &bid, NULL,
                            VCS_ZCODE_QUESTION_COMPARE, 2u, 5u, 0x74u);

    union {
        struct vcs_zcode_question_v1 q;
        struct vcs_zcode_knowledge_card_v1 kc;
    } qk_alias;
    memset(&qk_alias, 0x6b, sizeof(qk_alias));
    uint8_t qk_snap[sizeof(qk_alias)];
    memcpy(qk_snap, &qk_alias, sizeof(qk_alias));
    ok = (unsigned)(vcs_zcode_question_project(
        &qin, &pol, &qk_alias.kc, 1u, &qk_alias.q) == VCS_ZCODE_COLLECTIVE_ALIAS);
    ok &= (unsigned)(memcmp(&qk_alias, qk_snap, sizeof(qk_alias)) == 0);
    failures += col_check("f8-question-knowledge-alias-unclobbered", ok != 0u);

    union {
        struct vcs_zcode_question_pilot_v1 pilot;
        struct vcs_zcode_question_v1 q;
    } pq_alias;
    memset(&pq_alias, 0x4d, sizeof(pq_alias));
    uint8_t pq_snap[sizeof(pq_alias)];
    memcpy(pq_snap, &pq_alias, sizeof(pq_alias));
    ok = (unsigned)(vcs_zcode_question_pilot_project(
        &qin, 1u, &pol, NULL, 0, &pq_alias.pilot, &pq_alias.q) ==
        VCS_ZCODE_COLLECTIVE_ALIAS);
    ok &= (unsigned)(memcmp(&pq_alias, pq_snap, sizeof(pq_alias)) == 0);
    failures += col_check("f8-pilot-qout-alias-unclobbered", ok != 0u);

    size_t huge_in = SIZE_MAX / sizeof(struct vcs_zcode_question_input_v1) + 1u;
    struct vcs_zcode_question_pilot_v1 p_ovf;
    p_ovf.returned_count = 7u;
    ok = (unsigned)(vcs_zcode_question_pilot_project(
        &qin, huge_in, &pol, NULL, 0, &p_ovf, NULL) ==
        VCS_ZCODE_COLLECTIVE_CAPACITY);
    ok &= (unsigned)(p_ovf.returned_count == 0u);
    failures += col_check("f8-pilot-huge-count-capacity-zero", ok != 0u);

    union {
        struct vcs_zcode_knowledge_view_v1 view;
        struct vcs_zcode_knowledge_card_v1 card;
        size_t cnt;
    } kv_alias;
    memset(&kv_alias, 0x2a, sizeof(kv_alias));
    uint8_t kv_snap[sizeof(kv_alias)];
    memcpy(kv_snap, &kv_alias, sizeof(kv_alias));
    size_t cnt_keep = 99u;
    ok = (unsigned)(vcs_zcode_knowledge_project(
        &focus, NULL, NULL, 0u, &kv_alias.view, &kv_alias.card, 1u,
        &cnt_keep) == VCS_ZCODE_COLLECTIVE_ALIAS);
    ok &= (unsigned)(memcmp(&kv_alias, kv_snap, sizeof(kv_alias)) == 0);
    ok &= (unsigned)(cnt_keep == 99u);
    ok &= (unsigned)(vcs_zcode_knowledge_project(
        &focus, NULL, NULL, 0u, &kv_alias.view, NULL, 0u, &kv_alias.cnt) ==
        VCS_ZCODE_COLLECTIVE_ALIAS);
    failures += col_check("f8-knowledge-alias-unclobbered", ok != 0u);

    struct vcs_zcode_knowledge_view_v1 kv_ovf;
    struct vcs_zcode_knowledge_card_v1 kc_ovf;
    size_t huge_rec = SIZE_MAX / sizeof(struct vcs_zcode_knowledge_record_v1) + 1u;
    size_t huge_cap = SIZE_MAX / sizeof(struct vcs_zcode_knowledge_card_v1) + 1u;
    ok = (unsigned)(vcs_zcode_knowledge_project(
        &focus, NULL, NULL, huge_rec, &kv_ovf, NULL, 0u, NULL) ==
        VCS_ZCODE_COLLECTIVE_CAPACITY);
    ok &= (unsigned)(vcs_zcode_knowledge_project(
        &focus, NULL, NULL, 0u, &kv_ovf, &kc_ovf, huge_cap, NULL) ==
        VCS_ZCODE_COLLECTIVE_ALIAS);
    failures += col_check("f8-knowledge-overflow-guards", ok != 0u);
    return failures;
}

static int col_test_f8_partial_bid_and_forged_wire(void)
{
    int failures = 0;
    struct zcl_story_event_v1 events[7];
    struct zcl_story_graph_v1 graph;
    col_make_story(events, &graph, 7u, 0x80u);
    struct vcs_zcode_focus_v1 focus;
    col_make_focus(&focus, &graph, 0x80u);
    struct vcs_zcode_heuristic_v1 h;
    col_make_heuristic(&h, &focus, 0x81u, 0x82u);

    struct vcs_zcode_question_policy_v1 pol;
    vcs_zcode_question_policy_init(&pol);
    pol.min_information_gain_bp = 4000u;
    pol.min_decision_value_bp = 5000u;
    pol.max_acquisition_cost_milliunits = 1000u;

    /* Partial bid with IG+VAL+COST observed but OVERLAP missing -> INSUFFICIENT. */
    struct vcs_zcode_attention_bid_v1 bid_part, bid_bad, bid_full;
    uint16_t partial_obs = (uint16_t)(VCS_ZCODE_ATTENTION_METRIC_REQUIRED &
                                      ~VCS_ZCODE_ATTENTION_METRIC_OVERLAP);
    col_make_bid(&bid_part, &focus, &h, 8000u, 8000u, 100u, partial_obs, 0x83u);
    struct vcs_zcode_question_input_v1 in;
    struct vcs_zcode_question_v1 q, q_parsed;
    col_make_question_input(&in, &focus, &graph, &bid_part, NULL,
                            VCS_ZCODE_QUESTION_COMPARE, 2u, 5u, 0x84u);
    unsigned ok = (unsigned)(vcs_zcode_question_project(
        &in, &pol, NULL, 0, &q) == VCS_ZCODE_COLLECTIVE_OK);
    ok &= (unsigned)(q.verdict == VCS_ZCODE_QUESTION_INSUFFICIENT);
    failures += col_check("f8-partial-bid-missing-overlap-insufficient",
                          ok != 0u);

    /* Partial bid still validates priority_class and non-zero roots. */
    bid_bad = bid_part;
    bid_bad.priority_class = 0u;
    col_make_question_input(&in, &focus, &graph, &bid_bad, NULL,
                            VCS_ZCODE_QUESTION_COMPARE, 2u, 5u, 0x85u);
    failures += col_check("f8-partial-bid-bad-priority-rejected",
        vcs_zcode_question_project(&in, &pol, NULL, 0, &q) ==
            VCS_ZCODE_COLLECTIVE_RANGE);

    bid_bad = bid_part;
    memset(bid_bad.heuristic_root, 0, 32);
    col_make_question_input(&in, &focus, &graph, &bid_bad, NULL,
                            VCS_ZCODE_QUESTION_COMPARE, 2u, 5u, 0x86u);
    failures += col_check("f8-partial-bid-zero-root-rejected",
        vcs_zcode_question_project(&in, &pol, NULL, 0, &q) ==
            VCS_ZCODE_COLLECTIVE_ROOT_ZERO);

    /* Forged WORTH / NOT_WORTH / INSUFFICIENT wires fail parse validation. */
    col_make_bid(&bid_full, &focus, &h, 8000u, 8000u, 100u,
                 VCS_ZCODE_ATTENTION_METRIC_REQUIRED, 0x87u);
    col_make_question_input(&in, &focus, &graph, &bid_full, NULL,
                            VCS_ZCODE_QUESTION_COMPARE, 2u, 5u, 0x88u);
    uint8_t wire[VCS_ZCODE_QUESTION_WIRE_BYTES];
    uint8_t forged[VCS_ZCODE_QUESTION_WIRE_BYTES];
    ok = (unsigned)(vcs_zcode_question_project(&in, &pol, NULL, 0, &q) ==
                    VCS_ZCODE_COLLECTIVE_OK);
    ok &= (unsigned)(q.verdict == VCS_ZCODE_QUESTION_WORTH);
    ok &= (unsigned)(vcs_zcode_question_serialize(&q, wire) ==
                     VCS_ZCODE_COLLECTIVE_OK);

    memcpy(forged, wire, sizeof(wire));
    forged[16] = (uint8_t)(partial_obs & 0xffu);
    forged[17] = (uint8_t)((partial_obs >> 8) & 0xffu);
    ok &= (unsigned)(vcs_zcode_question_parse(
        forged, sizeof(forged), &q_parsed) == VCS_ZCODE_COLLECTIVE_SHAPE);

    forged[13] = VCS_ZCODE_QUESTION_NOT_WORTH;
    ok &= (unsigned)(vcs_zcode_question_parse(
        forged, sizeof(forged), &q_parsed) == VCS_ZCODE_COLLECTIVE_SHAPE);

    memcpy(forged, wire, sizeof(wire));
    forged[13] = VCS_ZCODE_QUESTION_INSUFFICIENT;
    ok &= (unsigned)(vcs_zcode_question_parse(
        forged, sizeof(forged), &q_parsed) == VCS_ZCODE_COLLECTIVE_SHAPE);

    /* ALREADY_KNOWN remains valid with partial observed_metrics. */
    memcpy(forged, wire, sizeof(wire));
    forged[13] = VCS_ZCODE_QUESTION_ALREADY_KNOWN;
    forged[16] = (uint8_t)(partial_obs & 0xffu);
    forged[17] = (uint8_t)((partial_obs >> 8) & 0xffu);
    ok &= (unsigned)(vcs_zcode_question_parse(
        forged, sizeof(forged), &q_parsed) == VCS_ZCODE_COLLECTIVE_OK);
    failures += col_check("f8-forged-verdict-metric-wires-rejected", ok != 0u);
    return failures;
}

#define COL_KPI_SUBJECT "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
#define COL_KPI_BASIS   "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

static struct vcs_zcode_kpi_query col_kpi_query(void)
{
    return (struct vcs_zcode_kpi_query){
        .kind = VCS_ZCODE_KPI_LAND_PASS,
        .subject_root = COL_KPI_SUBJECT, .basis_root = COL_KPI_BASIS,
        .deadline_unix = 100,
    };
}

static int col_test_kpi_prompt_invalid(void)
{
    char out[VCS_ZCODE_KPI_PROMPT_MAX];
    struct vcs_zcode_kpi_fact facts[] = {{"peer_count", 1}, {"peer_count", 2}};
    struct vcs_zcode_kpi_query query = col_kpi_query();
    query.facts = facts;
    query.fact_count = 2;
    int failures = col_check("KPI duplicate fact refused",
        !vcs_zcode_kpi_predict_build_prompt(&query, out, sizeof(out)));
    query.fact_count = 9;
    failures += col_check("KPI ninth fact refused",
        !vcs_zcode_kpi_predict_build_prompt(&query, out, sizeof(out)));
    query.fact_count = 1;
    facts[0].key = "peer-count";
    failures += col_check("KPI invalid key refused",
        !vcs_zcode_kpi_predict_build_prompt(&query, out, sizeof(out)));
    facts[0].key = "invented_fact";
    failures += col_check("KPI unlisted key refused",
        !vcs_zcode_kpi_predict_build_prompt(&query, out, sizeof(out)));
    query.fact_count = 0;
    query.kind = (enum vcs_zcode_kpi_kind)99;
    failures += col_check("KPI invalid kind refused",
        !vcs_zcode_kpi_predict_build_prompt(&query, out, sizeof(out)));
    query.kind = VCS_ZCODE_KPI_NODE_HEALTH;
    query.subject_root = "0000000000000000000000000000000000000000000000000000000000000000";
    failures += col_check("KPI zero root refused",
        !vcs_zcode_kpi_predict_build_prompt(&query, out, sizeof(out)));
    query.subject_root = COL_KPI_SUBJECT;
    query.basis_root = "abc";
    failures += col_check("KPI malformed root refused",
        !vcs_zcode_kpi_predict_build_prompt(&query, out, sizeof(out)));
    return failures;
}

static int col_test_kpi_prompt(void)
{
    static const char golden[] =
        "zcl.kpi_predict_prompt.v1\nkpi=LAND_PASS\nsubject_root=" COL_KPI_SUBJECT
        "\nbasis_root=" COL_KPI_BASIS "\ndeadline_unix=100\n"
        "Reply with exactly one token: 0..10000 (basis points) or UNKNOWN.\n"
        "peer_count=3\ntip_gap=-1\n";
    const struct vcs_zcode_kpi_fact facts[] = {{"tip_gap", -1}, {"peer_count", 3}};
    const struct vcs_zcode_kpi_fact permuted[] = {facts[1], facts[0]};
    struct vcs_zcode_kpi_query query = col_kpi_query();
    query.facts = facts;
    query.fact_count = 2;
    char out[sizeof(golden)];
    int failures = col_check("KPI golden prompt at exact capacity",
        vcs_zcode_kpi_predict_build_prompt(&query, out, sizeof(out)) &&
        memcmp(out, golden, sizeof(golden)) == 0);
    query.facts = permuted;
    failures += col_check("KPI permuted prompt is byte-identical",
        vcs_zcode_kpi_predict_build_prompt(&query, out, sizeof(out)) &&
        memcmp(out, golden, sizeof(golden)) == 0);
    failures += col_check("KPI one-byte overflow refused",
        !vcs_zcode_kpi_predict_build_prompt(&query, out, sizeof(out) - 1) &&
        out[0] == '\0');
    return failures + col_test_kpi_prompt_invalid();
}

static int col_test_kpi_parser(void)
{
    static const struct { const char *text; uint16_t bp; } valid[] = {
        {"0", 0}, {"1", 1}, {"4500", 4500}, {"5500", 5500},
        {"9999", 9999}, {"10000", 10000},
    };
    static const char *const malformed[] = {
        "", "00", "01", "+1", "-1", "10001", "1.0", "50%", "5000\n",
        " 1", "UNKNOWN extra", "unknown", "UNKNOWN\n", "5000x",
    };
    int failures = 0;
    for (size_t i = 0; i < sizeof(valid) / sizeof(valid[0]); i++) {
        uint16_t bp = UINT16_MAX;
        enum vcs_zcode_kpi_parse_status status =
            vcs_zcode_kpi_predict_parse(valid[i].text, strlen(valid[i].text), &bp);
        failures += col_check("KPI canonical probability",
            status == VCS_ZCODE_KPI_PARSE_VALID && bp == valid[i].bp);
    }
    for (size_t i = 0; i < sizeof(malformed) / sizeof(malformed[0]); i++)
        failures += col_check("KPI malformed token refused",
            vcs_zcode_kpi_predict_parse(malformed[i], strlen(malformed[i]), NULL)
                == VCS_ZCODE_KPI_PARSE_MALFORMED);
    failures += col_check("KPI exact UNKNOWN",
        vcs_zcode_kpi_predict_parse("UNKNOWN", 7, NULL) == VCS_ZCODE_KPI_PARSE_UNKNOWN);
    failures += col_check("KPI embedded NUL refused",
        vcs_zcode_kpi_predict_parse("1\0", 2, NULL) == VCS_ZCODE_KPI_PARSE_MALFORMED);
    return failures;
}

struct col_kpi_provider {
    const char *answers[2];
    unsigned calls;
    unsigned observations;
    unsigned change_on_observation;
    bool record_outcome;
    bool reach_deadline;
};

static bool col_kpi_observe(void *ctx, struct vcs_zcode_kpi_state *state)
{
    struct col_kpi_provider *provider = ctx;
    provider->observations++;
    bool changed = provider->observations >= provider->change_on_observation;
    state->now_unix = changed && provider->reach_deadline ? 100 : 90;
    state->outcome_already_recorded = changed && provider->record_outcome;
    return true;
}

static bool col_kpi_invoke(void *ctx, const char *engine, const char *prompt,
                           char *out, size_t cap, size_t *len)
{
    struct col_kpi_provider *provider = ctx;
    unsigned i = provider->calls++;
    if (i >= 2 || !provider->answers[i]) return false;
    if (strcmp(engine, i == 0 ? "a" : "b") != 0) return false;
    if (!strstr(prompt, "zcl.kpi_predict_prompt.v1")) return false;
    *len = strlen(provider->answers[i]);
    if (*len > cap) return false;
    memcpy(out, provider->answers[i], *len);
    return true;
}

static bool col_kpi_binding(const struct vcs_zcode_forecast_v1 *forecast,
                            uint16_t expected)
{
    uint8_t subject[32], basis[32], wire[VCS_ZCODE_FORECAST_WIRE_BYTES];
    memset(subject, 0xaa, sizeof(subject));
    memset(basis, 0xbb, sizeof(basis));
    unsigned ok = (unsigned)(forecast->prob_bp == expected);
    ok &= (unsigned)(forecast->created_unix == 90 && forecast->horizon_unix == 100);
    ok &= (unsigned)(forecast->subject_kind == VCS_ZCODE_FORECAST_SUBJECT_CANDIDATE);
    ok &= (unsigned)(forecast->forecast_kind == VCS_ZCODE_FORECAST_BINARY_OUTCOME);
    ok &= (unsigned)(memcmp(subject, forecast->subject_root, sizeof(subject)) == 0);
    ok &= (unsigned)(memcmp(basis, forecast->resolved_basis_root, sizeof(basis)) == 0);
    ok &= (unsigned)(strcmp(forecast->rationale, "LAND_PASS") == 0);
    ok &= (unsigned)(vcs_zcode_forecast_serialize(forecast, wire) == VCS_ZCODE_FORECAST_OK);
    return ok != 0u;
}

struct col_kpi_case {
    const char *name;
    const char *primary;
    const char *secondary;
    const char *family_b;
    uint16_t det_bp;
    unsigned change_on_observation;
    bool record_outcome;
    bool reach_deadline;
    enum vcs_zcode_kpi_predict_status status;
    unsigned calls;
    uint16_t bp;
};

static int col_kpi_run_case(const struct col_kpi_case *test)
{
    struct col_kpi_provider provider = {
        .answers = {test->primary, test->secondary},
        .change_on_observation = test->change_on_observation,
        .record_outcome = test->record_outcome,
        .reach_deadline = test->reach_deadline,
    };
    const struct vcs_zcode_kpi_policy policy = {
        .has_det = test->det_bp != 0, .det_prob_bp = test->det_bp,
        .engine_a = {"a", "family-a"},
        .engine_b = {test->family_b ? "b" : NULL, test->family_b},
        .observe = col_kpi_observe, .invoke = col_kpi_invoke, .ctx = &provider,
    };
    struct vcs_zcode_kpi_query query = col_kpi_query();
    struct vcs_zcode_kpi_result out;
    enum vcs_zcode_kpi_predict_status status =
        vcs_zcode_kpi_predict_run(&query, &policy, &out);
    bool advisory = col_flags_advisory(out.forecast.advisory_only,
        out.forecast.may_execute, out.forecast.may_accept, out.forecast.may_schedule);
    bool binding = status == VCS_ZCODE_KPI_PREDICT_SETTLED
        ? col_kpi_binding(&out.forecast, test->bp)
        : vcs_zcode_forecast_validate(&out.forecast) != VCS_ZCODE_FORECAST_OK;
    return col_check(test->name, advisory && binding && status == test->status &&
        out.calls == test->calls && provider.calls == test->calls);
}

static int col_test_kpi_run(void)
{
    static const struct col_kpi_case cases[] = {
        {"KPI deterministic-first", NULL, NULL, NULL, 4499, 0, false, false,
            VCS_ZCODE_KPI_PREDICT_SETTLED, 0, 4499},
        {"KPI decisive primary short-circuits opposite secondary", "7000", "3000",
            "family-b", 4500, 0, false, false, VCS_ZCODE_KPI_PREDICT_SETTLED, 1, 7000},
        {"KPI neutral primary escalates", "5000", "7000", "family-b", 5500, 0,
            false, false, VCS_ZCODE_KPI_PREDICT_SETTLED, 2, 7000},
        {"KPI UNKNOWN primary escalates", "UNKNOWN", "3000", "family-b", 0, 0,
            false, false, VCS_ZCODE_KPI_PREDICT_SETTLED, 2, 3000},
        {"KPI agreement settles after escalation", "5500", "7000", "family-b", 0, 0,
            false, false, VCS_ZCODE_KPI_PREDICT_SETTLED, 2, 7000},
        {"KPI same family refused", "5000", "7000", "family-a", 0, 0, false, false,
            VCS_ZCODE_KPI_PREDICT_INVALID, 0, 0},
        {"KPI cross-5000 disagreement abstains", "5001", "3000", "family-b", 0, 0,
            false, false, VCS_ZCODE_KPI_PREDICT_ABSTAIN, 2, 0},
        {"KPI malformed primary fails closed", "01", "7000", "family-b", 0, 0,
            false, false, VCS_ZCODE_KPI_PREDICT_MALFORMED, 1, 0},
        {"KPI malformed secondary fails closed", "5000", "50%", "family-b", 0, 0,
            false, false, VCS_ZCODE_KPI_PREDICT_MALFORMED, 2, 0},
        {"KPI two UNKNOWN replies stop at two calls", "UNKNOWN", "UNKNOWN",
            "family-b", 0, 0, false, false, VCS_ZCODE_KPI_PREDICT_ABSTAIN, 2, 0},
        {"KPI uncertain secondary abstains", "5000", "5500", "family-b", 0, 0,
            false, false, VCS_ZCODE_KPI_PREDICT_ABSTAIN, 2, 0},
        {"KPI uncertainty without secondary abstains", "4500", NULL, NULL, 0, 0,
            false, false, VCS_ZCODE_KPI_PREDICT_ABSTAIN, 1, 0},
        {"KPI deadline before dispatch", "7000", NULL, NULL, 0, 1, false, true,
            VCS_ZCODE_KPI_PREDICT_NOT_EX_ANTE, 0, 0},
        {"KPI outcome before deterministic settlement", NULL, NULL, NULL, 6000,
            1, true, false, VCS_ZCODE_KPI_PREDICT_NOT_EX_ANTE, 0, 0},
        {"KPI outcome during primary", "7000", NULL, NULL, 0, 2, true, false,
            VCS_ZCODE_KPI_PREDICT_NOT_EX_ANTE, 1, 0},
        {"KPI outcome before secondary", "5000", "7000", "family-b", 0, 3,
            true, false, VCS_ZCODE_KPI_PREDICT_NOT_EX_ANTE, 1, 0},
        {"KPI deadline during secondary", "5000", "7000", "family-b", 0, 4,
            false, true, VCS_ZCODE_KPI_PREDICT_NOT_EX_ANTE, 2, 0},
    };
    int failures = 0;
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++)
        failures += col_kpi_run_case(&cases[i]);
    return failures;
}

int test_zcode_collective(void)
{
    int failures = 0;
    failures += col_test_kpi_prompt();
    failures += col_test_kpi_parser();
    failures += col_test_kpi_run();
    failures += col_test_f1_authority_and_wire();
    failures += col_test_f2_belief_clustering();
    failures += col_test_f3_question_shapes();
    failures += col_test_f4_question_policy_and_knowledge();
    failures += col_test_f6_knowledge_view();
    failures += col_test_f5_f7_pilot_and_pins();
    failures += col_test_f8_alias_and_overflow();
    failures += col_test_f8_partial_bid_and_forged_wire();
    return failures;
}
