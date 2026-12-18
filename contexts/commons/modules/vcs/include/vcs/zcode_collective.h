/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: Strictly advisory BELIEF, QUESTION (20-question pilot), and
 * KNOWLEDGE projection views over existing ZVCS and ontology objects.
 *
 * Strictly passive and non-authoritative: every view and wire object enforces
 * advisory_only=true, may_execute=false, may_accept=false, may_schedule=false
 * (wire authority byte == 1 << 0) and performs zero CAS writes during
 * projection. Zero per-predictor Brier, leaderboard score, rank, reward, or
 * confidence-reward fields. Zero money, tokens, wallets, or competing
 * schedulers. */
#ifndef ZCL_VCS_ZCODE_COLLECTIVE_H
#define ZCL_VCS_ZCODE_COLLECTIVE_H

#include "ontology/story_graph.h"
#include "vcs/zcode_attention_bid.h"
#include "vcs/zcode_focus.h"
#include "vcs/zcode_forecast.h"
#include "vcs/zcode_heuristic_lifecycle.h"
#include "vcs/zcode_science.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define VCS_ZCODE_COLLECTIVE_VERSION 1u
#define VCS_ZCODE_COLLECTIVE_DOMAIN "zcl.collective.v1"
#define VCS_ZCODE_QUESTION_DOMAIN "zcl.question.v1"
#define VCS_ZCODE_QUESTION_POLICY_DOMAIN "zcl.question_policy.v1"

/* Pinned fixed wire sizes and authority byte offsets. */
#define VCS_ZCODE_BELIEF_WIRE_BYTES 132u
#define VCS_ZCODE_BELIEF_WIRE_AUTH_OFFSET 11u
#define VCS_ZCODE_QUESTION_POLICY_WIRE_BYTES 24u
#define VCS_ZCODE_QUESTION_POLICY_WIRE_AUTH_OFFSET 10u
#define VCS_ZCODE_QUESTION_WIRE_BYTES 512u
#define VCS_ZCODE_QUESTION_WIRE_AUTH_OFFSET 14u
#define VCS_ZCODE_QUESTION_PILOT_WIRE_BYTES 696u
#define VCS_ZCODE_QUESTION_PILOT_WIRE_AUTH_OFFSET 10u
#define VCS_ZCODE_KNOWLEDGE_CARD_WIRE_BYTES 176u
#define VCS_ZCODE_KNOWLEDGE_CARD_WIRE_AUTH_OFFSET 10u
#define VCS_ZCODE_KNOWLEDGE_VIEW_WIRE_BYTES 148u
#define VCS_ZCODE_KNOWLEDGE_VIEW_WIRE_AUTH_OFFSET 10u

/* Wire authority bitmask: bit 0 (ADVISORY_ONLY) MUST be set and all authority
 * bits and reserved upper bits MUST remain zero. */
#define VCS_ZCODE_COLLECTIVE_AUTH_ADVISORY_ONLY (1u << 0)
#define VCS_ZCODE_COLLECTIVE_AUTH_MAY_EXECUTE (1u << 1)
#define VCS_ZCODE_COLLECTIVE_AUTH_MAY_ACCEPT (1u << 2)
#define VCS_ZCODE_COLLECTIVE_AUTH_MAY_SCHEDULE (1u << 3)

#define VCS_ZCODE_BELIEF_MAX_FORECASTS 64u
#define VCS_ZCODE_BELIEF_DISSENT_BP 2000u
#define VCS_ZCODE_BELIEF_BP_SCALE 10000u

#define VCS_ZCODE_QUESTION_MIN_OPTIONS 2u
#define VCS_ZCODE_QUESTION_MAX_OPTIONS 8u
#define VCS_ZCODE_QUESTION_PILOT_MAX 20u

#define VCS_ZCODE_KNOWLEDGE_MAX_ENTRIES 64u
#define VCS_ZCODE_KNOWLEDGE_CARD_FLAG_REUSABLE (1u << 0)
#define VCS_ZCODE_KNOWLEDGE_CARD_FLAG_INVALIDATED (1u << 1)

enum vcs_zcode_collective_error {
    VCS_ZCODE_COLLECTIVE_OK = 0,
    VCS_ZCODE_COLLECTIVE_NULL,
    VCS_ZCODE_COLLECTIVE_ALIAS,
    VCS_ZCODE_COLLECTIVE_WIRE_SIZE,
    VCS_ZCODE_COLLECTIVE_MAGIC,
    VCS_ZCODE_COLLECTIVE_VERSION_ERROR,
    VCS_ZCODE_COLLECTIVE_RESERVED,
    VCS_ZCODE_COLLECTIVE_AUTHORITY,
    VCS_ZCODE_COLLECTIVE_ROOT_ZERO,
    VCS_ZCODE_COLLECTIVE_SHAPE,
    VCS_ZCODE_COLLECTIVE_BINDING,
    VCS_ZCODE_COLLECTIVE_INCOMPLETE,
    VCS_ZCODE_COLLECTIVE_INSUFFICIENT,
    VCS_ZCODE_COLLECTIVE_CAPACITY,
    VCS_ZCODE_COLLECTIVE_ORDER,
    VCS_ZCODE_COLLECTIVE_RANGE,
};

enum vcs_zcode_belief_status {
    VCS_ZCODE_BELIEF_COMPLETE = 1,
    VCS_ZCODE_BELIEF_INCOMPLETE = 2,
};

enum vcs_zcode_question_kind {
    VCS_ZCODE_QUESTION_CLASSIFY = 1,
    VCS_ZCODE_QUESTION_SELECT = 2,
    VCS_ZCODE_QUESTION_COMPARE = 3,
    VCS_ZCODE_QUESTION_PREDICT = 4,
};

enum vcs_zcode_question_verdict {
    VCS_ZCODE_QUESTION_WORTH = 1,
    VCS_ZCODE_QUESTION_NOT_WORTH = 2,
    VCS_ZCODE_QUESTION_INSUFFICIENT = 3,
    VCS_ZCODE_QUESTION_ALREADY_KNOWN = 4,
};

/* POD calibration digest copied from Slice 48 bound to one focus & subject.
 * n_eff_bp uses 10000 = 1.0000; bss_bp is signed basis points. */
struct vcs_zcode_belief_calibration_digest_v1 {
    uint8_t focus_root[32];
    uint8_t subject_root[32];
    uint32_t n_eff_bp;
    int32_t bss_bp;
};

struct vcs_zcode_belief_view_v1 {
    uint16_t schema_version;
    uint8_t status;
    bool advisory_only;
    bool may_execute;
    bool may_accept;
    bool may_schedule;
    uint8_t dissent;
    uint8_t correlation_disclosed;
    uint16_t forecast_count;
    uint16_t cluster_count;
    uint16_t unresolved_count;
    uint16_t min_prob_bp;
    uint16_t max_prob_bp;
    uint16_t median_prob_bp;
    uint32_t n_eff_bp;
    int32_t bss_bp;
    uint8_t focus_root[32];
    uint8_t subject_root[32];
    uint8_t clusters_root[32];
};

struct vcs_zcode_question_policy_v1 {
    uint16_t schema_version;
    bool advisory_only;
    bool may_execute;
    bool may_accept;
    bool may_schedule;
    uint16_t min_information_gain_bp;
    uint16_t min_decision_value_bp;
    uint64_t max_acquisition_cost_milliunits;
};

struct vcs_zcode_question_input_v1 {
    uint16_t schema_version;
    uint8_t kind;
    uint8_t option_count;
    uint8_t target_story_step;
    bool advisory_only;
    bool may_execute;
    bool may_accept;
    bool may_schedule;
    uint8_t focus_root[32];
    uint8_t story_graph_root[32];
    uint8_t evidence_root[32];
    uint8_t attention_bid_root[32];
    uint8_t subject_root[32];
    uint8_t applicability_root[32];
    uint8_t option_roots[VCS_ZCODE_QUESTION_MAX_OPTIONS][32];
    const struct vcs_zcode_focus_v1 *focus;
    const struct zcl_story_graph_v1 *story_graph;
    const struct vcs_zcode_attention_bid_v1 *attention_bid;
    const struct vcs_zcode_forecast_v1 *binary_forecast;
};

/* Strictly advisory zcl.question.v1 view. Carries NO probability field. */
struct vcs_zcode_question_v1 {
    uint16_t schema_version;
    uint8_t kind;
    uint8_t option_count;
    uint8_t target_story_step;
    uint8_t verdict;
    bool advisory_only;
    bool may_execute;
    bool may_accept;
    bool may_schedule;
    uint16_t observed_metrics;
    uint16_t information_gain_bp;
    uint16_t expected_user_value_bp;
    uint64_t expected_cost_milliunits;
    uint8_t focus_root[32];
    uint8_t story_graph_root[32];
    uint8_t evidence_root[32];
    uint8_t attention_bid_root[32];
    uint8_t subject_root[32];
    uint8_t applicability_root[32];
    uint8_t policy_root[32];
    uint8_t option_roots[VCS_ZCODE_QUESTION_MAX_OPTIONS][32];
};

struct vcs_zcode_question_pilot_v1 {
    uint16_t schema_version;
    bool advisory_only;
    bool may_execute;
    bool may_accept;
    bool may_schedule;
    uint16_t returned_count;
    uint16_t worth_count;
    uint16_t not_worth_count;
    uint16_t insufficient_count;
    uint16_t already_known_count;
    uint8_t policy_root[32];
    uint8_t question_roots[VCS_ZCODE_QUESTION_PILOT_MAX][32];
};

struct vcs_zcode_knowledge_record_v1 {
    const struct vcs_zcode_heuristic_v1 *heuristic;
    const struct vcs_zcode_science_statement_v1 *statement;
    const struct vcs_zcode_science_relation_set_v1 *relations;
    bool lesson_relevant;
    bool replication_qualified;
    uint8_t lifecycle_status;
    uint8_t derived_rule_root[32];
    uint8_t expected_effect_root[32];
    uint8_t evidence_root[32];
    uint8_t invalidation_root[32];
};

struct vcs_zcode_knowledge_card_v1 {
    uint16_t schema_version;
    bool advisory_only;
    bool may_execute;
    bool may_accept;
    bool may_schedule;
    bool reusable;
    bool invalidated;
    uint8_t applicability_root[32];
    uint8_t derived_rule_root[32];
    uint8_t expected_effect_root[32];
    uint8_t evidence_root[32];
    uint8_t invalidation_root[32];
};

struct vcs_zcode_knowledge_view_v1 {
    uint16_t schema_version;
    bool advisory_only;
    bool may_execute;
    bool may_accept;
    bool may_schedule;
    uint16_t matched_count;
    uint16_t reusable_count;
    uint16_t invalidated_count;
    uint16_t excluded_count;
    uint8_t focus_root[32];
    uint8_t task_root[32];
    uint8_t source_root[32];
    uint8_t cards_root[32];
};

const char *vcs_zcode_collective_error_string(
    enum vcs_zcode_collective_error error);

/* ── View 1: BELIEF ─────────────────────────────────────────────────────── */

void vcs_zcode_belief_init(struct vcs_zcode_belief_view_v1 *view);

enum vcs_zcode_collective_error vcs_zcode_belief_validate(
    const struct vcs_zcode_belief_view_v1 *view);

enum vcs_zcode_collective_error vcs_zcode_belief_serialize(
    const struct vcs_zcode_belief_view_v1 *view,
    uint8_t out[VCS_ZCODE_BELIEF_WIRE_BYTES]);

enum vcs_zcode_collective_error vcs_zcode_belief_parse(
    const uint8_t *wire, size_t wire_len,
    struct vcs_zcode_belief_view_v1 *out);

enum vcs_zcode_collective_error vcs_zcode_belief_root(
    const struct vcs_zcode_belief_view_v1 *view, uint8_t out[32]);

enum vcs_zcode_collective_error vcs_zcode_belief_project(
    const uint8_t focus_root[32],
    const uint8_t subject_root[32],
    const struct vcs_zcode_forecast_v1 *forecasts,
    const struct vcs_zcode_forecast_outcome_v1 *outcomes,
    size_t forecast_count,
    const struct vcs_zcode_belief_calibration_digest_v1 *digest,
    struct vcs_zcode_belief_view_v1 *out);

/* ── View 2: QUESTION & 20-Question Pilot ───────────────────────────────── */

void vcs_zcode_question_policy_init(
    struct vcs_zcode_question_policy_v1 *policy);

enum vcs_zcode_collective_error vcs_zcode_question_policy_validate(
    const struct vcs_zcode_question_policy_v1 *policy);

enum vcs_zcode_collective_error vcs_zcode_question_policy_serialize(
    const struct vcs_zcode_question_policy_v1 *policy,
    uint8_t out[VCS_ZCODE_QUESTION_POLICY_WIRE_BYTES]);

enum vcs_zcode_collective_error vcs_zcode_question_policy_parse(
    const uint8_t *wire, size_t wire_len,
    struct vcs_zcode_question_policy_v1 *out);

enum vcs_zcode_collective_error vcs_zcode_question_policy_root(
    const struct vcs_zcode_question_policy_v1 *policy, uint8_t out[32]);

void vcs_zcode_question_input_init(struct vcs_zcode_question_input_v1 *input);

void vcs_zcode_question_init(struct vcs_zcode_question_v1 *question);

enum vcs_zcode_collective_error vcs_zcode_question_validate(
    const struct vcs_zcode_question_v1 *question);

enum vcs_zcode_collective_error vcs_zcode_question_serialize(
    const struct vcs_zcode_question_v1 *question,
    uint8_t out[VCS_ZCODE_QUESTION_WIRE_BYTES]);

enum vcs_zcode_collective_error vcs_zcode_question_parse(
    const uint8_t *wire, size_t wire_len,
    struct vcs_zcode_question_v1 *out);

enum vcs_zcode_collective_error vcs_zcode_question_root(
    const struct vcs_zcode_question_v1 *question, uint8_t out[32]);

enum vcs_zcode_collective_error vcs_zcode_question_project(
    const struct vcs_zcode_question_input_v1 *input,
    const struct vcs_zcode_question_policy_v1 *policy,
    const struct vcs_zcode_knowledge_card_v1 *knowledge_cards,
    size_t knowledge_card_count,
    struct vcs_zcode_question_v1 *out);

void vcs_zcode_question_pilot_init(struct vcs_zcode_question_pilot_v1 *pilot);

enum vcs_zcode_collective_error vcs_zcode_question_pilot_validate(
    const struct vcs_zcode_question_pilot_v1 *pilot);

enum vcs_zcode_collective_error vcs_zcode_question_pilot_serialize(
    const struct vcs_zcode_question_pilot_v1 *pilot,
    uint8_t out[VCS_ZCODE_QUESTION_PILOT_WIRE_BYTES]);

enum vcs_zcode_collective_error vcs_zcode_question_pilot_parse(
    const uint8_t *wire, size_t wire_len,
    struct vcs_zcode_question_pilot_v1 *out);

enum vcs_zcode_collective_error vcs_zcode_question_pilot_root(
    const struct vcs_zcode_question_pilot_v1 *pilot, uint8_t out[32]);

enum vcs_zcode_collective_error vcs_zcode_question_pilot_project(
    const struct vcs_zcode_question_input_v1 *inputs,
    size_t input_count,
    const struct vcs_zcode_question_policy_v1 *policy,
    const struct vcs_zcode_knowledge_card_v1 *knowledge_cards,
    size_t knowledge_card_count,
    struct vcs_zcode_question_pilot_v1 *pilot_out,
    struct vcs_zcode_question_v1 *questions_out);

/* ── View 3: KNOWLEDGE ──────────────────────────────────────────────────── */

void vcs_zcode_knowledge_card_init(struct vcs_zcode_knowledge_card_v1 *card);

enum vcs_zcode_collective_error vcs_zcode_knowledge_card_validate(
    const struct vcs_zcode_knowledge_card_v1 *card);

enum vcs_zcode_collective_error vcs_zcode_knowledge_card_serialize(
    const struct vcs_zcode_knowledge_card_v1 *card,
    uint8_t out[VCS_ZCODE_KNOWLEDGE_CARD_WIRE_BYTES]);

enum vcs_zcode_collective_error vcs_zcode_knowledge_card_parse(
    const uint8_t *wire, size_t wire_len,
    struct vcs_zcode_knowledge_card_v1 *out);

enum vcs_zcode_collective_error vcs_zcode_knowledge_card_root(
    const struct vcs_zcode_knowledge_card_v1 *card, uint8_t out[32]);

void vcs_zcode_knowledge_view_init(struct vcs_zcode_knowledge_view_v1 *view);

enum vcs_zcode_collective_error vcs_zcode_knowledge_view_validate(
    const struct vcs_zcode_knowledge_view_v1 *view);

enum vcs_zcode_collective_error vcs_zcode_knowledge_view_serialize(
    const struct vcs_zcode_knowledge_view_v1 *view,
    uint8_t out[VCS_ZCODE_KNOWLEDGE_VIEW_WIRE_BYTES]);

enum vcs_zcode_collective_error vcs_zcode_knowledge_view_parse(
    const uint8_t *wire, size_t wire_len,
    struct vcs_zcode_knowledge_view_v1 *out);

enum vcs_zcode_collective_error vcs_zcode_knowledge_view_root(
    const struct vcs_zcode_knowledge_view_v1 *view, uint8_t out[32]);

enum vcs_zcode_collective_error vcs_zcode_knowledge_project(
    const struct vcs_zcode_focus_v1 *focus,
    const uint8_t applicability_filter_opt[32],
    const struct vcs_zcode_knowledge_record_v1 *records,
    size_t record_count,
    struct vcs_zcode_knowledge_view_v1 *view_out,
    struct vcs_zcode_knowledge_card_v1 *cards_out,
    size_t cards_cap,
    size_t *cards_count_out);

#endif /* ZCL_VCS_ZCODE_COLLECTIVE_H */
