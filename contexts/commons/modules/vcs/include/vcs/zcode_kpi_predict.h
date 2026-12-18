/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: Bounded advisory KPI prediction API for the native forecast model. */
#ifndef VCS_ZCODE_KPI_PREDICT_H
#define VCS_ZCODE_KPI_PREDICT_H

#include "vcs/zcode_forecast.h"

#define VCS_ZCODE_KPI_PROMPT_MAX 1024u
#define VCS_ZCODE_KPI_FACT_MAX 8u
#define VCS_ZCODE_KPI_TOKEN_MAX 7u

enum vcs_zcode_kpi_kind {
    VCS_ZCODE_KPI_LAND_PASS,
    VCS_ZCODE_KPI_REVIEW_DEFECT,
    VCS_ZCODE_KPI_KPI_WIN,
    VCS_ZCODE_KPI_NODE_HEALTH,
};

struct vcs_zcode_kpi_fact {
    const char *key;
    int64_t value;
};

struct vcs_zcode_kpi_query {
    enum vcs_zcode_kpi_kind kind;
    const char *subject_root; /* Canonical lowercase hex. */
    const char *basis_root;   /* Canonical lowercase hex. */
    int64_t deadline_unix;
    const struct vcs_zcode_kpi_fact *facts;
    size_t fact_count;
};

/* Allowed keys: baseline_bp, candidate_bp, defect_count, elapsed_seconds,
 * peer_count, queue_depth, sample_count, tip_gap. On failure, out is empty
 * if it has space. Input strings and facts must not overlap out. */
bool vcs_zcode_kpi_predict_build_prompt(const struct vcs_zcode_kpi_query *query,
                                       char *out, size_t cap);

enum vcs_zcode_kpi_parse_status {
    VCS_ZCODE_KPI_PARSE_MALFORMED,
    VCS_ZCODE_KPI_PARSE_UNKNOWN,
    VCS_ZCODE_KPI_PARSE_VALID,
};

/* prob_bp is optional and is written only for VALID. */
enum vcs_zcode_kpi_parse_status vcs_zcode_kpi_predict_parse(
    const char *bytes, size_t len, uint16_t *prob_bp);

struct vcs_zcode_kpi_engine {
    const char *engine;
    const char *family; /* Canonical caller-assigned provider family ID. */
};

struct vcs_zcode_kpi_state {
    int64_t now_unix;
    bool outcome_already_recorded;
};

/* Observe the current time and outcome for this KPI, or return false on
 * failure. Invoke writes at most cap bytes and reports the actual length
 * without a terminator. Truncation or provider failure must return false. */
typedef bool (*vcs_zcode_kpi_observe_fn)(void *ctx,
                                       struct vcs_zcode_kpi_state *state);
typedef bool (*vcs_zcode_kpi_invoke_fn)(void *ctx, const char *engine,
                                      const char *prompt, char *out,
                                      size_t cap, size_t *len);

struct vcs_zcode_kpi_policy {
    bool has_det;
    uint16_t det_prob_bp;
    struct vcs_zcode_kpi_engine engine_a;
    struct vcs_zcode_kpi_engine engine_b; /* Both fields NULL when disabled. */
    vcs_zcode_kpi_observe_fn observe;
    vcs_zcode_kpi_invoke_fn invoke;
    void *ctx;
};

enum vcs_zcode_kpi_predict_status {
    VCS_ZCODE_KPI_PREDICT_INVALID,
    VCS_ZCODE_KPI_PREDICT_NOT_EX_ANTE,
    VCS_ZCODE_KPI_PREDICT_MALFORMED,
    VCS_ZCODE_KPI_PREDICT_ABSTAIN,
    VCS_ZCODE_KPI_PREDICT_SETTLED,
};

struct vcs_zcode_kpi_result {
    unsigned calls;
    struct vcs_zcode_forecast_v1 forecast;
};

/* Only SETTLED produces a valid forecast. All returned forecasts carry
 * advisory-only flags. The query and policy must stay immutable during run.
 * Secondary must be decisive and cannot oppose a numeric primary across
 * 5000. A primary of 5000 or UNKNOWN leaves the direction open. */
enum vcs_zcode_kpi_predict_status vcs_zcode_kpi_predict_run(
    const struct vcs_zcode_kpi_query *query,
    const struct vcs_zcode_kpi_policy *policy,
    struct vcs_zcode_kpi_result *out);

#endif
