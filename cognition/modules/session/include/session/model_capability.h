/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: Pure, allocation-free empirical model routing. No execution authority. */
#ifndef ZCL_SESSION_MODEL_CAPABILITY_H
#define ZCL_SESSION_MODEL_CAPABILITY_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#define ZCL_MODEL_MAX_PROFILES 64u
#define ZCL_MODEL_MAX_PAIRS 32u
/* v1 wire: version[1], zero-padded family[24], model_id[32], effort/task/loc
 * bytes[3], eight LE u32 counters[32], quarantine[1], credits[1], reserved[3].
 * Decode rejects noncanonical string padding and nonzero reserved bytes. */
#define ZCL_MODEL_PROFILE_WIRE_BYTES 97u
enum zcl_model_effort { ZCL_MODEL_EFFORT_LOW=1, ZCL_MODEL_EFFORT_MEDIUM, ZCL_MODEL_EFFORT_HIGH, ZCL_MODEL_EFFORT_XHIGH };
enum zcl_model_task_class { ZCL_MODEL_TASK_BUILD=1, ZCL_MODEL_TASK_AUDIT, ZCL_MODEL_TASK_HUNT, ZCL_MODEL_TASK_REPRO };
enum zcl_model_loc_band { ZCL_MODEL_LOC_SMALL=1, ZCL_MODEL_LOC_MEDIUM, ZCL_MODEL_LOC_LARGE };
enum zcl_model_outcome { ZCL_MODEL_OUTCOME_PASS=1, ZCL_MODEL_OUTCOME_FAIL, ZCL_MODEL_OUTCOME_STALL };
struct zcl_model_key {
    char family[24], model_id[32];
    enum zcl_model_effort effort;
    enum zcl_model_task_class task_class;
    enum zcl_model_loc_band loc_band;
};
struct zcl_model_receipt {
    struct zcl_model_key key;
    enum zcl_model_outcome outcome;
    uint32_t elapsed_ms, tp_findings, fp_findings, escaped_defects;
    char target_family[24];
};
struct zcl_model_profile {
    struct zcl_model_key key;
    uint32_t runs, passes, fails, stalls, tp_total, fp_total, escaped_total, ewma_ms;
    bool quarantined;
    uint8_t probe_credits;
};
struct zcl_model_pair_stat {
    char author_family[24], auditor_family[24];
    uint32_t audits, catches, escapes;
};
/* Stall minimum must be positive; stall percentage is 1..100 and max FP
 * percentage is 0..100. Quarantine requires positive stalls >= minimum and
 * stalls*100 >= runs*pct. FP percentage is fp/(tp+fp); no findings is valid. */
struct zcl_model_router_policy {
    uint32_t stall_quarantine_min_runs, stall_quarantine_pct, explore_min_runs, max_fp_pct;
    bool require_cross_family_audit;
};
struct zcl_model_table {
    size_t profile_count, pair_count;
    struct zcl_model_profile profiles[ZCL_MODEL_MAX_PROFILES];
    struct zcl_model_pair_stat pairs[ZCL_MODEL_MAX_PAIRS];
};
void zcl_model_table_init(struct zcl_model_table *t);
[[nodiscard]] bool zcl_model_key_valid(const struct zcl_model_key *key);
[[nodiscard]] bool zcl_model_table_record(struct zcl_model_table *t, const struct zcl_model_router_policy *pol, const struct zcl_model_receipt *r);
/* Only an existing quarantined profile may be cleared; credits must be nonzero.
 * Each subsequent receipt consumes one credit, suppressing historic quarantine
 * until the last credit is consumed. Const routing never consumes credits;
 * repeated selections before a receipt do not represent separate probes. */
[[nodiscard]] bool zcl_model_table_clear_quarantine(struct zcl_model_table *t, const struct zcl_model_key *key, uint8_t probe_credits);
/* Invalid/quarantined/excess-FP profiles score INT32_MIN. Score uses per-mille
 * passes minus 1500*stall rate, +100*TP/runs, -100*escapes, -500*FP/findings,
 * and -min(100, ewma_ms/1000), clamped to [INT32_MIN+1, INT32_MAX]. */
[[nodiscard]] int32_t zcl_model_profile_score(const struct zcl_model_profile *p, const struct zcl_model_router_policy *pol);
/* Prefer eligible recovery profiles with probe credits, marking exploration;
 * ties use lowest runs then key order. Otherwise explore eligible profiles
 * below explore_min_runs every fourth sequence or
 * when none is proven; prefer lowest runs. Otherwise maximize score plus audit
 * pair (100*catches/audits - 100*escapes/audits). Ties: model ID, effort,
 * family, task, loc. Exclude author family only for required cross-family AUDIT;
 * such audits require a nonempty author family.
 * Failure leaves outputs unchanged. All functions perform no I/O or allocation. */
[[nodiscard]] bool zcl_model_route_select(const struct zcl_model_table *t, const struct zcl_model_router_policy *pol, enum zcl_model_task_class task, enum zcl_model_loc_band loc, const char *exclude_family, uint64_t seq, struct zcl_model_key *out, bool *explore);
[[nodiscard]] bool zcl_model_profile_encode(const struct zcl_model_profile *p, uint8_t *out, size_t capacity, size_t *written);
[[nodiscard]] bool zcl_model_profile_decode(struct zcl_model_profile *out, const uint8_t *wire, size_t len);
[[nodiscard]] bool zcl_model_table_digest(const struct zcl_model_table *t, uint8_t out[32]);
#endif
