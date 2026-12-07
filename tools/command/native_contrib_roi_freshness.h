/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: pre-claim blob and interface freshness, soft-lease contention,
 * and a pure-integer value-density score for volunteer jobs. */
#ifndef ZCL_NATIVE_CONTRIB_ROI_FRESHNESS_H
#define ZCL_NATIVE_CONTRIB_ROI_FRESHNESS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Needle movement per job. Zero is cosmetic churn and scores nothing. */
enum zcl_contrib_needle_weight : uint32_t {
    ZCL_NEEDLE_COSMETIC_CHURN = 0u,
    ZCL_NEEDLE_DOC_CLAIM_PARITY = 2000u,
    ZCL_NEEDLE_STRICT_WARNING_GUARD = 4000u,
    ZCL_NEEDLE_CONFIRMED_DEFECT = 7000u,
    ZCL_NEEDLE_SYNC_PERF_OR_MEM = 7500u,
    ZCL_NEEDLE_WIN32_EXE_BLOCKER = 8500u,
    ZCL_NEEDLE_P0_HEALTH_OR_SECURITY = 10000u
};

/* rel_path passes zcl_contrib_path_ok. expected_blob_sha3_hex is 64
 * lowercase hex digits and a NUL. */
struct zcl_contrib_file_pin {
    char rel_path[256];
    char expected_blob_sha3_hex[65];
};

struct zcl_contrib_freshness_report {
    bool fresh;
    size_t files_checked;
    size_t first_drifted_index;
    char reason[64];
};

/* is_verify_role false: PATCH_* exclusive lease, 20 minutes.
 * is_verify_role true: VERIFY_ONLY lease, 5 minutes, K=2. */
struct zcl_contrib_lease_entry {
    char rel_path[256];
    int64_t claimed_at_unix;
    bool is_verify_role;
};

struct zcl_contrib_contention_state {
    uint32_t active_patch_claims;
    uint32_t active_verify_claims;
    uint32_t rebase_rejects_6h;
    uint32_t contention_penalty_bps;
    bool patch_lease_blocked;
    bool verify_slot_available;
};

/* 64-bit integer score. A zero needle returns 0. Other inputs are
 * clamped, then num/den is clamped into uint32_t. */
uint32_t zcl_contrib_compute_roi_score(uint32_t needle_weight,
                                       uint32_t mission_urgency_bps,
                                       uint32_t historical_land_bps,
                                       uint32_t est_tokens,
                                       uint32_t contention_penalty_bps);

/* Fail closed. fresh and reason "fresh" only when every pin matches
 * and the interface pin matches when it is non-empty.
 * first_drifted_index is SIZE_MAX when no pin is at fault. */
bool zcl_contrib_check_freshness(const char *repo_root,
                                 const struct zcl_contrib_file_pin *pins,
                                 size_t pin_count,
                                 const char *expected_iface_sha3_hex,
                                 const char *local_iface_sha3_hex,
                                 struct zcl_contrib_freshness_report *out);

/* Active PATCH leases are younger than 1200s. Active VERIFY leases
 * are younger than 300s. Penalty is capped at 30000 bps. */
bool zcl_contrib_eval_contention(const char *const *owned_paths,
                                 size_t owned_count,
                                 const struct zcl_contrib_lease_entry *leases,
                                 size_t lease_count,
                                 uint32_t rebase_rejects_6h,
                                 int64_t now_unix,
                                 struct zcl_contrib_contention_state *out);

#endif /* ZCL_NATIVE_CONTRIB_ROI_FRESHNESS_H */
