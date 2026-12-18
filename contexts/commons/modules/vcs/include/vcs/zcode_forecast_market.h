/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: Passive advisory forecast market primitives — deterministic 5-domain
 * question-ID roots, companion 248-byte zcl.forecast.provenance.v1 CAS object,
 * pure-integer pairwise correlation & Kish n_eff_bp anti-echo-chamber ensemble,
 * strictly causal rolling historical baselines (bss_bp / lss_mnat_delta), and
 * rebuildable read-only CAS projection index.
 *
 * Strictly passive and non-authoritative: zero money, zero tokens, zero
 * wallets, zero competing schedulers, zero execution/acceptance authority.
 * Pure ISO C23 integer math: zero floating point, zero libm. */
#ifndef ZCL_VCS_ZCODE_FORECAST_MARKET_H
#define ZCL_VCS_ZCODE_FORECAST_MARKET_H

#include "vcs/zcode_forecast.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define VCS_ZCODE_FORECAST_SUBJECT_ID_DOMAIN "zcl.forecast.subject.v1"
#define VCS_ZCODE_FORECAST_QUESTION_ID_DOMAIN "zcl.forecast.question.v1"
#define VCS_ZCODE_FORECAST_EVIDENCE_SET_DOMAIN "zcl.forecast.evidence_set.v1"

#define VCS_ZCODE_FORECAST_PROVENANCE_DOMAIN "zcl.forecast.provenance.v1"
#define VCS_ZCODE_FORECAST_PROVENANCE_VERSION 1u
#define VCS_ZCODE_FORECAST_PROVENANCE_WIRE_BYTES 248u
#define VCS_ZCODE_FORECAST_PROVENANCE_MODEL_MAX 32u

#define VCS_ZCODE_FORECAST_PROV_OBS_TOKENS (1u << 0)
#define VCS_ZCODE_FORECAST_PROV_OBS_LATENCY (1u << 1)
#define VCS_ZCODE_FORECAST_PROV_OBS_EVIDENCE (1u << 2)
#define VCS_ZCODE_FORECAST_PROV_OBS_MASK_ALL \
    (VCS_ZCODE_FORECAST_PROV_OBS_TOKENS | \
     VCS_ZCODE_FORECAST_PROV_OBS_LATENCY | \
     VCS_ZCODE_FORECAST_PROV_OBS_EVIDENCE)

#define VCS_ZCODE_FORECAST_MARKET_MAX_ENSEMBLE 64u
#define VCS_ZCODE_FORECAST_MARKET_MAX_EVIDENCE_PER_ITEM 8u
#define VCS_ZCODE_FORECAST_RHO_BP_MAX 10000u
#define VCS_ZCODE_FORECAST_RHO_LINEAGE_BP 4000u
#define VCS_ZCODE_FORECAST_RHO_CONTEXT_BP 3500u
#define VCS_ZCODE_FORECAST_RHO_MODEL_BP 2000u
#define VCS_ZCODE_FORECAST_RHO_HOST_BP 500u

#define VCS_ZCODE_FORECAST_BASELINE_DEFAULT_WINDOW 50u
#define VCS_ZCODE_FORECAST_BASELINE_MIN_SAMPLES 20u
#define VCS_ZCODE_FORECAST_BASELINE_MAX_WINDOW 512u
#define VCS_ZCODE_FORECAST_BOOTSTRAP_MAX_RESAMPLES 2000u

#define VCS_ZCODE_FORECAST_INDEX_MAX_FORECASTS 2048u
#define VCS_ZCODE_FORECAST_INDEX_MAX_PROVENANCES 2048u
#define VCS_ZCODE_FORECAST_DOMAIN_SLUG_MAX 64u

enum vcs_zcode_forecast_domain {
    VCS_ZCODE_FORECAST_DOMAIN_UNKNOWN = 0,
    VCS_ZCODE_FORECAST_DOMAIN_LAND_ACCEPT = 1,
    VCS_ZCODE_FORECAST_DOMAIN_PROOF_DURATION_MS = 2,
    VCS_ZCODE_FORECAST_DOMAIN_PROOF_CPU_MS = 3,
    VCS_ZCODE_FORECAST_DOMAIN_PLATFORM_PASS = 4,
    VCS_ZCODE_FORECAST_DOMAIN_BENCH_DELTA_BP = 5,
};

enum vcs_zcode_forecast_predicate_op {
    VCS_ZCODE_FORECAST_PRED_EQ_TRUE = 1,
    VCS_ZCODE_FORECAST_PRED_LE_THRESHOLD = 2,
    VCS_ZCODE_FORECAST_PRED_GE_THRESHOLD = 3,
};

/* Companion immutable CAS object (248 bytes fixed wire, magic "ZCFPRV1\n").
 * Keeps Slice 41's 424-byte zcl.forecast.v1 wire 100% frozen while recording
 * anti-echo-chamber structural correlation identity and measured overhead. */
struct vcs_zcode_forecast_provenance_v1 {
    uint16_t schema_version;
    uint16_t observed_mask;
    uint16_t evidence_root_count;
    uint16_t reserved;
    uint8_t forecast_root[32];
    uint8_t context_digest[32];
    uint8_t host_id[32];
    uint8_t parent_lineage_id[32];
    uint8_t evidence_set_root[32];
    char model_family[VCS_ZCODE_FORECAST_PROVENANCE_MODEL_MAX];
    uint32_t prompt_tokens;
    uint32_t completion_tokens;
    uint32_t forecast_latency_ms;
    uint32_t reserved_tail;
};

struct vcs_zcode_forecast_ensemble_item_v1 {
    struct vcs_zcode_forecast_v1 forecast;
    bool has_provenance;
    struct vcs_zcode_forecast_provenance_v1 provenance;
    uint8_t evidence_roots[VCS_ZCODE_FORECAST_MARKET_MAX_EVIDENCE_PER_ITEM][32];
    size_t evidence_count;
};

struct vcs_zcode_forecast_ensemble_v1 {
    bool advisory_only;
    bool may_execute;
    bool may_accept;
    bool may_schedule;
    uint32_t raw_count;
    uint32_t cluster_count;
    uint32_t unattested_count;
    uint32_t n_eff_bp;
    uint16_t weighted_prob_bp;
    uint16_t raw_mean_prob_bp;
    uint16_t echo_shift_bp;
    uint16_t stdev_bp;
    uint16_t raw_stdev_bp;
    uint16_t iqr_bp;
    uint16_t cluster_iqr_bp;
    uint16_t evidence_coverage_bp;
    uint32_t distinct_evidence_roots;
};

struct vcs_zcode_forecast_history_point_v1 {
    int64_t event_end_unix;
    bool outcome_true;
    bool valid;
};

struct vcs_zcode_forecast_baseline_h0_v1 {
    bool available;
    uint32_t window_n;
    uint32_t min_samples;
    uint32_t sample_count;
    uint32_t hits;
    uint16_t prob_bp;
};

struct vcs_zcode_forecast_skill_item_v1 {
    uint16_t model_prob_bp;
    uint16_t h0_prob_bp;
    bool h0_available;
    bool outcome_true;
};

struct vcs_zcode_forecast_baseline_eval_v1 {
    bool advisory_only;
    bool may_execute;
    bool may_accept;
    bool may_schedule;
    uint32_t window_n;
    uint32_t min_samples;
    bool h0_available;
    bool bss_available;
    bool lss_available;
    bool trimmed1_available;
    bool bootstrap_ci_available;
    uint64_t matched_count;
    uint16_t h0_prob_bp;
    uint64_t h0_mean_brier_e8;
    uint64_t model_mean_brier_e8;
    uint32_t h0_mean_log_mnat;
    uint32_t model_mean_log_mnat;
    int64_t bss_bp;
    int64_t lss_mnat_delta;
    int64_t lss_bp;
    int64_t lss_mnat_delta_trimmed1;
    int64_t bootstrap_bss_ci95_lo_bp;
};

struct vcs_zcode_forecast_index_forecast_entry {
    uint8_t forecast_root[32];
    struct vcs_zcode_forecast_v1 forecast;
};

struct vcs_zcode_forecast_index_provenance_entry {
    uint8_t provenance_root[32];
    struct vcs_zcode_forecast_provenance_v1 provenance;
};

struct vcs_zcode_forecast_index;

struct vcs_zcode_forecast_outcome_record_v1 {
    struct vcs_zcode_forecast_outcome_v1 outcome;
    int64_t event_start_unix;
    bool has_forecast_root;
};

struct vcs_zcode_forecast_outcome_feed_v1 {
    struct vcs_zcode_forecast_outcome_record_v1 *outcomes;
    size_t outcome_count;
    struct vcs_zcode_forecast_history_point_v1 *history;
    size_t history_count;
    bool history_capped;
    uint64_t history_omitted_rows;
};

/* Parse and validate one of the 5 target domain slugs:
 *   land.accept.v1
 *   proof.duration_ms
 *   proof.cpu_ms
 *   platform.pass.<os>.<arch>
 *   bench.delta_bp */
bool vcs_zcode_forecast_domain_parse(
    const char *domain_slug,
    enum vcs_zcode_forecast_domain *kind_out,
    uint8_t *default_subject_kind_out,
    uint8_t *default_pred_op_out);

const char *vcs_zcode_forecast_domain_default_resolver(
    enum vcs_zcode_forecast_domain kind);

/* Deterministic question-ID root helpers:
 * - subject_root = SHA3-256("zcl.forecast.subject.v1\0" || subject_kind_u8 ||
 *                           canonical_subject_bytes)
 * - question_root = SHA3-256("zcl.forecast.question.v1\0" || domain_slug_nul ||
 *                            predicate_op_u8 || threshold_i64_le ||
 *                            extra_pin_32B || resolver_authority_slug_nul) */
enum vcs_zcode_forecast_error vcs_zcode_forecast_subject_root(
    uint8_t subject_kind, const uint8_t *canonical_subject_bytes,
    size_t canonical_len, uint8_t out[32]);

enum vcs_zcode_forecast_error vcs_zcode_forecast_question_root(
    const char *domain_slug, uint8_t predicate_op, int64_t threshold,
    const uint8_t extra_pin[32], const char *resolver_authority_slug,
    uint8_t out[32]);

/* Strict ex-ante temporal ordering gate:
 * When event_start_unix > 0, enforces:
 *   created_unix < event_start_unix <= resolved_unix <= horizon_unix
 * When event_start_unix == 0, enforces:
 *   created_unix < resolved_unix <= horizon_unix
 * Post-hoc creation (created_unix >= event_start_unix or >= resolved_unix)
 * returns VCS_ZCODE_FORECAST_POST_HOC. */
enum vcs_zcode_forecast_error vcs_zcode_forecast_check_ex_ante(
    const struct vcs_zcode_forecast_v1 *forecast,
    int64_t event_start_unix, int64_t resolved_unix);

/* Canonical evidence-set root over deduplicated sorted 32-byte roots. */
enum vcs_zcode_forecast_error vcs_zcode_forecast_evidence_set_root(
    const uint8_t (*roots)[32], size_t count,
    uint8_t out[32], uint16_t *unique_count_out);

/* Companion 248-byte zcl.forecast.provenance.v1 codec and CAS store/load. */
void vcs_zcode_forecast_provenance_init(
    struct vcs_zcode_forecast_provenance_v1 *prov);

enum vcs_zcode_forecast_error vcs_zcode_forecast_provenance_validate(
    const struct vcs_zcode_forecast_provenance_v1 *prov);

enum vcs_zcode_forecast_error vcs_zcode_forecast_provenance_serialize(
    const struct vcs_zcode_forecast_provenance_v1 *prov,
    uint8_t out[VCS_ZCODE_FORECAST_PROVENANCE_WIRE_BYTES]);

enum vcs_zcode_forecast_error vcs_zcode_forecast_provenance_parse(
    const uint8_t *wire, size_t wire_len,
    struct vcs_zcode_forecast_provenance_v1 *out);

enum vcs_zcode_forecast_error vcs_zcode_forecast_provenance_root(
    const struct vcs_zcode_forecast_provenance_v1 *prov, uint8_t out[32]);

enum vcs_zcode_forecast_error vcs_zcode_forecast_provenance_store(
    const char *workspace,
    const struct vcs_zcode_forecast_provenance_v1 *prov,
    uint8_t root_out[32]);

enum vcs_zcode_forecast_error vcs_zcode_forecast_provenance_load(
    const char *workspace, const uint8_t expected_root[32],
    struct vcs_zcode_forecast_provenance_v1 *out);

/* Pure-integer pairwise correlation rho_bp(i, j) in [0..10000].
 * Unattested/NULL provenance fails closed to 10000 (anti-sybil). */
uint16_t vcs_zcode_forecast_pair_rho_bp(
    const struct vcs_zcode_forecast_provenance_v1 *a,
    const struct vcs_zcode_forecast_provenance_v1 *b,
    bool same_item);

/* Pure-integer Kish effective independent sample size & anti-echo ensemble. */
enum vcs_zcode_forecast_error vcs_zcode_forecast_ensemble_compute(
    const struct vcs_zcode_forecast_ensemble_item_v1 *items, size_t count,
    struct vcs_zcode_forecast_ensemble_v1 *out);

/* Strictly causal rolling historical baseline H0 (never fabricates when
 * sample_count < min_samples, source_capped, or omitted_rows > 0). */
void vcs_zcode_forecast_baseline_h0_compute(
    const struct vcs_zcode_forecast_history_point_v1 *history,
    size_t history_count, bool source_capped, uint64_t omitted_rows,
    int64_t cutoff_unix, uint32_t window_n, uint32_t min_samples,
    struct vcs_zcode_forecast_baseline_h0_v1 *out);

/* Pure-integer Brier Skill Score (bss_bp), log-score skill (lss_mnat_delta),
 * outlier sensitivity check (lss_mnat_delta_trimmed1), and deterministic
 * paired bootstrap 95% CI lower bound. */
enum vcs_zcode_forecast_error vcs_zcode_forecast_baseline_evaluate(
    const struct vcs_zcode_forecast_skill_item_v1 *items, size_t count,
    uint32_t window_n, uint32_t min_samples, uint32_t bootstrap_resamples,
    struct vcs_zcode_forecast_baseline_eval_v1 *out);

/* Rebuildable read-only CAS projection index over zcl.forecast.v1 and
 * zcl.forecast.provenance.v1 objects in <workspace>/.zvcs/objects. */
struct vcs_zcode_forecast_index *vcs_zcode_forecast_index_build(
    const char *workspace);

void vcs_zcode_forecast_index_free(struct vcs_zcode_forecast_index *index);

size_t vcs_zcode_forecast_index_forecast_count(
    const struct vcs_zcode_forecast_index *index);

const struct vcs_zcode_forecast_index_forecast_entry *
vcs_zcode_forecast_index_forecast_at(
    const struct vcs_zcode_forecast_index *index, size_t i);

size_t vcs_zcode_forecast_index_provenance_count(
    const struct vcs_zcode_forecast_index *index);

const struct vcs_zcode_forecast_index_provenance_entry *
vcs_zcode_forecast_index_provenance_at(
    const struct vcs_zcode_forecast_index *index, size_t i);

const struct vcs_zcode_forecast_index_provenance_entry *
vcs_zcode_forecast_index_find_provenance(
    const struct vcs_zcode_forecast_index *index,
    const uint8_t forecast_root[32]);

size_t vcs_zcode_forecast_index_skipped_invalid(
    const struct vcs_zcode_forecast_index *index);

bool vcs_zcode_forecast_index_capped(
    const struct vcs_zcode_forecast_index *index);

/* Read-only JSONL outcome & historical baseline feed loader for
 * zcode.focus.calibrate. Never mutates files or fabricates missing rows. */
bool vcs_zcode_forecast_outcome_feed_load_jsonl(
    const char *path, const char *domain_slug, int64_t threshold,
    struct vcs_zcode_forecast_outcome_feed_v1 *out);

void vcs_zcode_forecast_outcome_feed_free(
    struct vcs_zcode_forecast_outcome_feed_v1 *feed);

/* ── Passive advisory collective learning pilot measurement (P5) ───────────
 * Pure-integer, strictly read-only, zero-float aggregate comparison across
 * four experimental arms (deterministic causal H0, qualified retrieval,
 * single-model, and anti-echo multi-model ensemble). Cost is telemetry only:
 * zero money, zero pricing, zero tokens, zero individual model leaderboards. */

#define VCS_ZCODE_FORECAST_PILOT_SPLIT_DOMAIN "zcl.pilot_split.v1"
#define VCS_ZCODE_FORECAST_PILOT_MANIFEST_DOMAIN "zcl.pilot_split_manifest.v1"
#define VCS_ZCODE_FORECAST_PILOT_GOLDEN_QUESTIONS 20u
#define VCS_ZCODE_FORECAST_PILOT_MAX_QUESTIONS 64u
#define VCS_ZCODE_FORECAST_PILOT_ARM_COUNT 4u
#define VCS_ZCODE_FORECAST_PILOT_RATIO_SCALE UINT64_C(1000000)

enum vcs_zcode_forecast_pilot_arm {
    VCS_ZCODE_FORECAST_PILOT_ARM_DETERMINISTIC = 0,
    VCS_ZCODE_FORECAST_PILOT_ARM_RETRIEVAL = 1,
    VCS_ZCODE_FORECAST_PILOT_ARM_SINGLE_MODEL = 2,
    VCS_ZCODE_FORECAST_PILOT_ARM_MULTI_MODEL = 3,
};

struct vcs_zcode_forecast_pilot_usage_binding_v1 {
    uint8_t task_root[32];
    uint64_t attempt_id;
    uint8_t fleet_cost_receipt_root[32];
};

struct vcs_zcode_forecast_pilot_usage_v1 {
    bool has_cost;
    bool has_invocations;
    bool has_recomputation;
    bool binding_ambiguous;
    uint32_t invocation_count;
    uint32_t proof_reuse_count;
    uint32_t duplicate_actions;
    uint64_t cost_micro_usd;
    const struct vcs_zcode_forecast_pilot_usage_binding_v1 *binding;
};

struct vcs_zcode_forecast_pilot_arm_input_v1 {
    bool present;
    bool lesson_relevant;
    bool verified_reuse;
    int64_t evidence_receipt_unix;
    const struct vcs_zcode_forecast_ensemble_item_v1 *forecasts;
    size_t forecast_count;
    struct vcs_zcode_forecast_pilot_usage_v1 usage;
};

struct vcs_zcode_forecast_pilot_question_v1 {
    uint8_t preregistration_root[32];
    uint8_t subject_root[32];
    uint8_t resolved_basis_root[32];
    uint8_t focus_root[32];
    uint8_t story_graph_root[32];
    uint8_t attention_bid_root[32];
    uint8_t receipt_root[32];
    int64_t event_start_unix;
    int64_t h0_cutoff_unix;
    struct vcs_zcode_forecast_outcome_v1 outcome;
    const struct vcs_zcode_forecast_history_point_v1 *history;
    size_t history_count;
    bool history_capped;
    uint64_t history_omitted_rows;
    struct vcs_zcode_forecast_pilot_arm_input_v1
        arms[VCS_ZCODE_FORECAST_PILOT_ARM_COUNT];
};

struct vcs_zcode_forecast_pilot_input_v1 {
    uint8_t preregistration_root[32];
    const struct vcs_zcode_forecast_pilot_question_v1 *questions;
    size_t question_count;
    uint32_t h0_window_n;
    uint32_t h0_min_samples;
};

struct vcs_zcode_forecast_pilot_split_metrics_v1 {
    bool available;
    uint32_t expected_count;
    uint32_t scored_count;
    uint32_t cost_known_count;
    uint64_t h0_sum_log_mnat;
    uint64_t arm_sum_log_mnat;
    uint32_t h0_mean_log_mnat;
    uint32_t arm_mean_log_mnat;
    int64_t gain_mnat;
    int64_t mean_gain_mnat;
    bool has_cost_total;
    uint64_t cost_micro_usd;
    bool has_gain_per_micro_usd_e6;
    int64_t gain_per_micro_usd_e6;
};

struct vcs_zcode_forecast_pilot_arm_report_v1 {
    uint8_t arm_kind;
    bool complete;
    uint32_t excluded_post_hoc_count;
    uint32_t excluded_expired_count;
    uint32_t excluded_echo_count;
    uint32_t excluded_ineligible_count;
    uint32_t min_cluster_count;
    uint32_t min_n_eff_bp;
    struct vcs_zcode_forecast_pilot_split_metrics_v1 total;
    struct vcs_zcode_forecast_pilot_split_metrics_v1 calibration;
    struct vcs_zcode_forecast_pilot_split_metrics_v1 heldout;
    bool has_generalization_gap;
    int64_t generalization_gap_mnat;
};

struct vcs_zcode_forecast_pilot_report_v1 {
    bool advisory_only;
    bool may_execute;
    bool may_accept;
    bool may_schedule;
    bool complete;
    uint32_t question_count;
    uint32_t calibration_count;
    uint32_t heldout_count;
    uint32_t h0_unavailable_count;
    uint32_t excluded_row_count;
    uint8_t preregistration_root[32];
    uint8_t split_manifest_root[32];
    struct vcs_zcode_forecast_pilot_arm_report_v1
        arms[VCS_ZCODE_FORECAST_PILOT_ARM_COUNT];
    bool has_eliminated_inference;
    uint32_t eliminated_inference_count;
    bool has_eliminated_inference_cost;
    uint64_t eliminated_inference_micro_usd;
    bool has_avoided_recomputation;
    uint64_t avoided_recomputation_count;
    uint64_t duplicate_actions_count;
};

/* Pure-integer collective learning pilot fold with deterministic preregistered
 * calibration/held-out split, strict ex-ante & binding validation, checked
 * arithmetic, and advisory-only aggregate output. Zeroes `out` on every
 * non-alias error; never writes files or invokes models. */
enum vcs_zcode_forecast_error vcs_zcode_forecast_pilot_measure(
    const struct vcs_zcode_forecast_pilot_input_v1 *input,
    struct vcs_zcode_forecast_pilot_report_v1 *out);

#endif /* ZCL_VCS_ZCODE_FORECAST_MARKET_H */
