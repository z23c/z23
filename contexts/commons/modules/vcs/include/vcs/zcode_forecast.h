/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: Passive, advisory-only zcl.forecast.v1 immutable CAS object and
 * deterministic integer Brier / fixed-point milli-nat log-score calibration.
 *
 * Strictly passive and non-authoritative: forecasts and calibration records
 * carry explicit advisory-only boundaries (advisory_only=true,
 * may_execute=false, may_accept=false, may_schedule=false) and NEVER gate
 * builds, landings, proof acceptance, or scheduling. Zero money, zero tokens,
 * zero wallets, zero competing ledgers. */
#ifndef ZCL_VCS_ZCODE_FORECAST_H
#define ZCL_VCS_ZCODE_FORECAST_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define VCS_ZCODE_FORECAST_DOMAIN "zcl.forecast.v1"
#define VCS_ZCODE_FORECAST_RATIONALE_DOMAIN "zcl.forecast.rationale.v1"
#define VCS_ZCODE_FORECAST_VERSION 1u
#define VCS_ZCODE_FORECAST_WIRE_BYTES 424u

#define VCS_ZCODE_FORECAST_PROB_BP_MAX 10000u
#define VCS_ZCODE_FORECAST_LOG_CLAMP_MIN_BP 1u
#define VCS_ZCODE_FORECAST_LOG_CLAMP_MAX_BP 9999u
#define VCS_ZCODE_FORECAST_BRIER_SCALE UINT64_C(100000000)
#define VCS_ZCODE_FORECAST_PREDICTOR_MAX 64u
#define VCS_ZCODE_FORECAST_RATIONALE_MAX 128u
#define VCS_ZCODE_FORECAST_DECILE_BUCKETS 10u
#define VCS_ZCODE_FORECAST_MAX_STORY_STEP 7u

/* Wire authority bitmask: bit 0 (ADVISORY_ONLY) MUST be set and all authority
 * bits and reserved upper bits MUST remain zero. */
#define VCS_ZCODE_FORECAST_AUTH_ADVISORY_ONLY (1u << 0)
#define VCS_ZCODE_FORECAST_AUTH_MAY_EXECUTE (1u << 1)
#define VCS_ZCODE_FORECAST_AUTH_MAY_ACCEPT (1u << 2)
#define VCS_ZCODE_FORECAST_AUTH_MAY_SCHEDULE (1u << 3)

enum vcs_zcode_forecast_subject_kind {
    VCS_ZCODE_FORECAST_SUBJECT_CLAIM = 1,
    VCS_ZCODE_FORECAST_SUBJECT_SITUATION = 2,
    VCS_ZCODE_FORECAST_SUBJECT_CANDIDATE = 3,
    VCS_ZCODE_FORECAST_SUBJECT_EXPERIMENT = 4,
    VCS_ZCODE_FORECAST_SUBJECT_BUILD_GATE = 5,
};

enum vcs_zcode_forecast_kind {
    VCS_ZCODE_FORECAST_BINARY_OUTCOME = 1,
    VCS_ZCODE_FORECAST_RANK_BEST = 2,
};

enum vcs_zcode_forecast_outcome_state {
    VCS_ZCODE_FORECAST_OUTCOME_UNRESOLVED = 0,
    VCS_ZCODE_FORECAST_OUTCOME_FALSE = 1,
    VCS_ZCODE_FORECAST_OUTCOME_TRUE = 2,
};

enum vcs_zcode_forecast_error {
    VCS_ZCODE_FORECAST_OK = 0,
    VCS_ZCODE_FORECAST_NULL,
    VCS_ZCODE_FORECAST_ALIAS,
    VCS_ZCODE_FORECAST_WIRE_SIZE,
    VCS_ZCODE_FORECAST_MAGIC,
    VCS_ZCODE_FORECAST_VERSION_ERROR,
    VCS_ZCODE_FORECAST_RESERVED,
    VCS_ZCODE_FORECAST_AUTHORITY,
    VCS_ZCODE_FORECAST_SUBJECT_KIND,
    VCS_ZCODE_FORECAST_KIND,
    VCS_ZCODE_FORECAST_PROB_RANGE,
    VCS_ZCODE_FORECAST_TIMESTAMP,
    VCS_ZCODE_FORECAST_ROOT_ZERO,
    VCS_ZCODE_FORECAST_PREDICTOR,
    VCS_ZCODE_FORECAST_RATIONALE,
    VCS_ZCODE_FORECAST_BINDING,
    VCS_ZCODE_FORECAST_UNRESOLVED,
    VCS_ZCODE_FORECAST_POST_HOC,
    VCS_ZCODE_FORECAST_EXPIRED,
    VCS_ZCODE_FORECAST_CAS,
    VCS_ZCODE_FORECAST_OVERFLOW,
};

struct vcs_zcode_forecast_v1 {
    uint16_t schema_version;
    uint8_t subject_kind;
    uint8_t forecast_kind;
    uint8_t target_story_step;
    bool advisory_only;
    bool may_execute;
    bool may_accept;
    bool may_schedule;
    uint16_t prob_bp;
    uint16_t flags;
    int64_t created_unix;
    int64_t horizon_unix;
    uint8_t subject_root[32];
    uint8_t focus_root[32];
    uint8_t story_graph_root[32];
    uint8_t attention_bid_root[32];
    uint8_t resolved_basis_root[32];
    uint8_t rationale_digest[32];
    char predictor_id[VCS_ZCODE_FORECAST_PREDICTOR_MAX];
    char rationale[VCS_ZCODE_FORECAST_RATIONALE_MAX];
};

struct vcs_zcode_forecast_outcome_v1 {
    uint8_t forecast_root[32];
    uint8_t subject_root[32];
    uint8_t resolved_basis_root[32];
    uint8_t evidence_root[32];
    int64_t resolved_unix;
    uint8_t outcome;
};

struct vcs_zcode_forecast_score_v1 {
    bool advisory_only;
    bool may_execute;
    bool may_accept;
    bool may_schedule;
    uint16_t prob_bp;
    uint8_t outcome;
    uint64_t brier_e8;
    uint32_t log_loss_mnat;
};

struct vcs_zcode_forecast_bucket_v1 {
    uint64_t count;
    uint64_t sum_prob_bp;
    uint64_t sum_outcomes;
    uint64_t sum_brier_e8;
    uint64_t sum_log_mnat;
    uint16_t mean_prob_bp;
    uint16_t empirical_rate_bp;
    uint64_t mean_brier_e8;
    uint32_t mean_log_mnat;
};

struct vcs_zcode_forecast_calibration_v1 {
    bool advisory_only;
    bool may_execute;
    bool may_accept;
    bool may_schedule;
    uint64_t total_inputs;
    uint64_t scored_count;
    uint64_t unresolved_count;
    uint64_t rejected_post_hoc_count;
    uint64_t rejected_expired_count;
    uint64_t rejected_invalid_count;
    uint64_t sum_brier_e8;
    uint64_t sum_log_mnat;
    uint64_t mean_brier_e8;
    uint32_t mean_log_mnat;
    uint16_t ece_bp;
    struct vcs_zcode_forecast_bucket_v1
        buckets[VCS_ZCODE_FORECAST_DECILE_BUCKETS];
};

const char *vcs_zcode_forecast_error_string(
    enum vcs_zcode_forecast_error error);

void vcs_zcode_forecast_init(struct vcs_zcode_forecast_v1 *forecast);

enum vcs_zcode_forecast_error vcs_zcode_forecast_rationale_digest(
    const char *rationale, uint8_t out[32]);

enum vcs_zcode_forecast_error vcs_zcode_forecast_set_rationale(
    struct vcs_zcode_forecast_v1 *forecast, const char *rationale);

enum vcs_zcode_forecast_error vcs_zcode_forecast_validate(
    const struct vcs_zcode_forecast_v1 *forecast);

enum vcs_zcode_forecast_error vcs_zcode_forecast_serialize(
    const struct vcs_zcode_forecast_v1 *forecast,
    uint8_t out[VCS_ZCODE_FORECAST_WIRE_BYTES]);

enum vcs_zcode_forecast_error vcs_zcode_forecast_parse(
    const uint8_t *wire, size_t wire_len,
    struct vcs_zcode_forecast_v1 *out);

enum vcs_zcode_forecast_error vcs_zcode_forecast_root(
    const struct vcs_zcode_forecast_v1 *forecast, uint8_t out[32]);

/* Store and load immutable zcl.forecast.v1 objects in ZVCS CAS under their
 * canonical SHA3-256 root. Store verifies exact readback and re-rooting;
 * load rejects missing, oversized, malformed, or hash-mismatched objects.
 * Grants zero execution, acceptance, or scheduling authority. */
enum vcs_zcode_forecast_error vcs_zcode_forecast_store(
    const char *workspace, const struct vcs_zcode_forecast_v1 *forecast,
    uint8_t root_out[32]);

enum vcs_zcode_forecast_error vcs_zcode_forecast_load(
    const char *workspace, const uint8_t expected_root[32],
    struct vcs_zcode_forecast_v1 *out);

/* Ex-ante temporal integrity gate: rejects post-hoc forecasts
 * (created_unix >= resolved_unix) with VCS_ZCODE_FORECAST_POST_HOC and
 * post-horizon outcomes (resolved_unix > horizon_unix) with
 * VCS_ZCODE_FORECAST_EXPIRED. */
enum vcs_zcode_forecast_error vcs_zcode_forecast_check_temporal(
    const struct vcs_zcode_forecast_v1 *forecast, int64_t resolved_unix);

/* Deterministic integer proper scoring primitives (zero libm, zero float):
 * - brier_e8: exact (prob_bp - outcome*10000)^2 in [0..100000000].
 * - log_loss_mnat: deterministic rounded -1000*ln(p_eff) in milli-nats with
 *   p_eff clamped to [1..9999] bp ([0..9210] milli-nats). */
enum vcs_zcode_forecast_error vcs_zcode_forecast_brier_e8(
    uint16_t prob_bp, bool outcome_true, uint64_t *brier_e8_out);

enum vcs_zcode_forecast_error vcs_zcode_forecast_log_loss_mnat(
    uint16_t prob_bp, bool outcome_true, uint32_t *log_loss_mnat_out);

/* Score a single (forecast, outcome) pair with full structural, root-binding,
 * advisory-authority, and ex-ante temporal enforcement. */
enum vcs_zcode_forecast_error vcs_zcode_forecast_score_pair(
    const struct vcs_zcode_forecast_v1 *forecast,
    const struct vcs_zcode_forecast_outcome_v1 *outcome,
    struct vcs_zcode_forecast_score_v1 *score_out);

/* Pure read-only decile calibration fold over forecast/outcome pairs.
 * Post-hoc, expired, unresolved, and invalid pairs are explicitly counted and
 * NEVER contaminate bucket totals, mean scores, or ece_bp. */
void vcs_zcode_forecast_calibration_init(
    struct vcs_zcode_forecast_calibration_v1 *cal);

enum vcs_zcode_forecast_error vcs_zcode_forecast_calibration_add(
    struct vcs_zcode_forecast_calibration_v1 *cal,
    const struct vcs_zcode_forecast_v1 *forecast,
    const struct vcs_zcode_forecast_outcome_v1 *outcome);

enum vcs_zcode_forecast_error vcs_zcode_forecast_calibration_finalize(
    struct vcs_zcode_forecast_calibration_v1 *cal);

enum vcs_zcode_forecast_error vcs_zcode_forecast_calibrate(
    const struct vcs_zcode_forecast_v1 *forecasts,
    const struct vcs_zcode_forecast_outcome_v1 *outcomes,
    size_t count,
    struct vcs_zcode_forecast_calibration_v1 *cal_out);

#endif /* ZCL_VCS_ZCODE_FORECAST_H */
