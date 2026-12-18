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
 * v2 wire: version[1], zero-padded family[24], model_id[32], adapter_id[24],
 * effort/task/loc[3], ten LE u32 counters[40], cost_micro_usd_total[8],
 * quarantine[1], credits[1], reserved[2].
 * Decode rejects noncanonical string padding and nonzero reserved bytes. */
#define ZCL_MODEL_PROFILE_WIRE_BYTES 97u
#define ZCL_MODEL_PROFILE_V2_WIRE_BYTES 136u
/* v2 policy wire: version[1], selected key(family[24], model_id[32],
 * adapter_id[24], effort/task/loc[3]), router policy(four LE u32[16],
 * cross_family[1]), explore[1], context_band[1], reserved[1],
 * max_cost_micro_usd[8], table_digest[32]. */
#define ZCL_MODEL_POLICY_V2_WIRE_BYTES 144u
enum zcl_model_effort { ZCL_MODEL_EFFORT_LOW=1, ZCL_MODEL_EFFORT_MEDIUM, ZCL_MODEL_EFFORT_HIGH, ZCL_MODEL_EFFORT_XHIGH };
enum zcl_model_task_class { ZCL_MODEL_TASK_BUILD=1, ZCL_MODEL_TASK_AUDIT, ZCL_MODEL_TASK_HUNT, ZCL_MODEL_TASK_REPRO };
enum zcl_model_loc_band { ZCL_MODEL_LOC_SMALL=1, ZCL_MODEL_LOC_MEDIUM, ZCL_MODEL_LOC_LARGE };
enum zcl_model_outcome { ZCL_MODEL_OUTCOME_PASS=1, ZCL_MODEL_OUTCOME_FAIL, ZCL_MODEL_OUTCOME_STALL };
struct zcl_model_key {
    char family[24], model_id[32];
    enum zcl_model_effort effort;
    enum zcl_model_task_class task_class;
    enum zcl_model_loc_band loc_band;
    char adapter_id[24];
};
struct zcl_model_receipt {
    struct zcl_model_key key;
    enum zcl_model_outcome outcome;
    uint32_t elapsed_ms, tp_findings, fp_findings, escaped_defects;
    char target_family[24];
    bool accepted_work;
    bool cost_known;
    uint64_t cost_micro_usd;
};
struct zcl_model_profile {
    struct zcl_model_key key;
    uint32_t runs, passes, fails, stalls, tp_total, fp_total, escaped_total, ewma_ms;
    bool quarantined;
    uint8_t probe_credits;
    uint32_t accepted_total, priced_runs;
    uint64_t cost_micro_usd_total;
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
struct zcl_model_policy_v2 {
    struct zcl_model_key selected_key;
    struct zcl_model_router_policy router_policy;
    uint64_t max_cost_micro_usd;
    uint8_t table_digest[32];
    bool explore;
    enum zcl_model_loc_band context_band;
};
struct zcl_model_table {
    size_t profile_count, pair_count;
    struct zcl_model_profile profiles[ZCL_MODEL_MAX_PROFILES];
    struct zcl_model_pair_stat pairs[ZCL_MODEL_MAX_PAIRS];
};
void zcl_model_table_init(struct zcl_model_table *t);
[[nodiscard]] bool zcl_model_key_valid(const struct zcl_model_key *key);
[[nodiscard]] enum zcl_model_loc_band zcl_model_context_band_from_lines(uint64_t lines);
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
/* True when p satisfies policy checks, runs >= explore_min_runs (and > 0),
 * complete cost coverage (priced_runs == runs), positive spend, and at least
 * one accepted work item. */
[[nodiscard]] bool zcl_model_profile_cost_qualified(const struct zcl_model_profile *p, const struct zcl_model_router_policy *pol);
/* Portable pure-integer milli-accepted-work per USD:
 * (accepted_total * 1000000000ULL) / cost_micro_usd_total, or 0 if unpriced/zero. */
[[nodiscard]] uint64_t zcl_model_profile_milli_accepted_per_usd(const struct zcl_model_profile *p);
/* Prefer eligible recovery profiles with probe credits, marking exploration;
 * ties use lowest runs then key order. Otherwise explore eligible profiles
 * below explore_min_runs every fourth sequence or
 * when none is proven; prefer lowest runs. Otherwise maximize score plus audit
 * pair (100*catches/audits - 100*escapes/audits). Ties: model ID, effort,
 * family, task, loc, adapter ID. Exclude author family only for required
 * cross-family AUDIT; such audits require a nonempty author family.
 * Failure leaves outputs unchanged. All functions perform no I/O or allocation. */
[[nodiscard]] bool zcl_model_route_select(const struct zcl_model_table *t, const struct zcl_model_router_policy *pol, enum zcl_model_task_class task, enum zcl_model_loc_band loc, const char *exclude_family, uint64_t seq, struct zcl_model_key *out, bool *explore);
/* Cost-aware v2 routing: probes and exploration mirror v1, while exploit
 * requires zcl_model_profile_cost_qualified() and ranks primarily by
 * milli-accepted-work per USD descending, tie-broken by v1 score + audit pair
 * (including escaped defects) and deterministic key order. */
[[nodiscard]] bool zcl_model_route_select_v2(const struct zcl_model_table *t, const struct zcl_model_router_policy *pol, enum zcl_model_task_class task, enum zcl_model_loc_band loc, const char *exclude_family, uint64_t seq, struct zcl_model_key *out, bool *explore);
[[nodiscard]] bool zcl_model_profile_encode(const struct zcl_model_profile *p, uint8_t *out, size_t capacity, size_t *written);
[[nodiscard]] bool zcl_model_profile_decode(struct zcl_model_profile *out, const uint8_t *wire, size_t len);
[[nodiscard]] bool zcl_model_profile_v2_encode(const struct zcl_model_profile *p, uint8_t *out, size_t capacity, size_t *written);
[[nodiscard]] bool zcl_model_profile_v2_decode(struct zcl_model_profile *out, const uint8_t *wire, size_t len);
[[nodiscard]] bool zcl_model_table_digest(const struct zcl_model_table *t, uint8_t out[32]);
[[nodiscard]] bool zcl_model_table_digest_v2(const struct zcl_model_table *t, uint8_t out[32]);
[[nodiscard]] bool zcl_model_policy_v2_encode(const struct zcl_model_policy_v2 *policy, uint8_t *out, size_t capacity, size_t *written);
[[nodiscard]] bool zcl_model_policy_v2_decode(struct zcl_model_policy_v2 *out, const uint8_t *wire, size_t len);
[[nodiscard]] bool zcl_model_policy_v2_root(const struct zcl_model_policy_v2 *policy, uint8_t out[32]);
#endif
