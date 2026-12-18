/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: Pure-integer advisory attention projection joining Shared Focus,
 * StoryGraph, frontier attention bids, and zcl.forecast.v1 records.
 *
 * Strictly advisory and non-authoritative: zero execution, acceptance, or
 * scheduling authority, zero money/zatoshis/tokens, zero CAS writes, zero
 * floating-point arithmetic or libm, zero __uint128_t. */
#ifndef ZCL_VCS_ZCODE_ATTENTION_ADVISORY_H
#define ZCL_VCS_ZCODE_ATTENTION_ADVISORY_H

#include "vcs/zcode_attention_bid.h"
#include "vcs/zcode_focus.h"
#include "vcs/zcode_forecast.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define VCS_ZCODE_ATTENTION_ADVISORY_DOMAIN "zcl.attention_advisory.v1"
#define VCS_ZCODE_ATTENTION_ADVISORY_MAX 8u
#define VCS_ZCODE_ATTENTION_ADVISORY_SLOTS 4u

enum vcs_zcode_attention_advisory_slot {
    VCS_ZCODE_ATTENTION_SLOT_CPU_SAVED = 0,
    VCS_ZCODE_ATTENTION_SLOT_UNBLOCK = 1,
    VCS_ZCODE_ATTENTION_SLOT_MODEL_COST_EFF = 2,
    VCS_ZCODE_ATTENTION_SLOT_REVIEW_DEFECT = 3,
};

enum vcs_zcode_attention_advisory_error {
    VCS_ZCODE_ATTENTION_ADVISORY_OK = 0,
    VCS_ZCODE_ATTENTION_ADVISORY_NULL,
    VCS_ZCODE_ATTENTION_ADVISORY_ALIAS,
    VCS_ZCODE_ATTENTION_ADVISORY_CAPACITY,
    VCS_ZCODE_ATTENTION_ADVISORY_AUTHORITY,
    VCS_ZCODE_ATTENTION_ADVISORY_BINDING,
    VCS_ZCODE_ATTENTION_ADVISORY_INVALID,
    VCS_ZCODE_ATTENTION_ADVISORY_CAS,
};

/* POD calibration summary compatible with Kish n_eff_bp and rolling-H0 bss_bp.
 * Uncalibrated states (n_eff_bp == 0 or bss_bp <= 0) clamp skill to 0 so rows
 * remain visible at rank_key == 0 in deterministic bid_root order. */
struct vcs_zcode_attention_calibration_v1 {
    uint32_t n_eff_bp;
    int32_t bss_bp;
};

struct vcs_zcode_attention_advisory_input_v1 {
    size_t bid_index;
    struct vcs_zcode_forecast_v1
        forecasts[VCS_ZCODE_ATTENTION_ADVISORY_SLOTS];
    struct vcs_zcode_attention_calibration_v1 calibration;
};

struct vcs_zcode_attention_advisory_row_v1 {
    size_t bid_index;
    uint8_t bid_root[32];
    uint16_t cpu_saved_bp;
    uint16_t unblock_bp;
    uint16_t model_cost_eff_bp;
    uint16_t review_defect_bp;
    uint32_t guided_bp;
    uint32_t skill_bp;
    uint32_t rank_key;
    uint32_t n_eff_bp;
    int32_t bss_bp;
    bool advisory_only;
    bool may_execute;
    bool may_accept;
    bool may_schedule;
};

const char *vcs_zcode_attention_advisory_error_string(
    enum vcs_zcode_attention_advisory_error error);

/* Pure-integer advisory projection over frontier attention bids and their
 * bound 4-slot zcl.forecast.v1 records. Never mutates inputs and writes
 * nothing to disk or CAS.
 *
 * Fail-closed rules:
 * - NULL pointers -> NULL (outputs untouched).
 * - Overlapping output/input spans -> ALIAS (outputs untouched).
 * - input_count > 8, bid_count/frontier_count > 64, or out_capacity < count
 *   -> CAPACITY (out_rows untouched; *out_count = 0).
 * - Any forecast authority violation -> AUTHORITY (out_rows zeroed, count 0).
 * - Any root/frontier/slot-1/slot-2-cost mismatch -> BINDING (out_rows zeroed,
 *   count 0).
 * - Any other structural validation error -> INVALID (out_rows zeroed, 0). */
enum vcs_zcode_attention_advisory_error
vcs_zcode_attention_advisory_project(
    const struct vcs_zcode_focus_v1 *focus,
    const struct vcs_zcode_attention_bid_v1 *bids,
    const struct vcs_zcode_heuristic_v1 *heuristics,
    size_t bid_count,
    const size_t *frontier_indices,
    size_t frontier_count,
    const struct vcs_zcode_attention_advisory_input_v1 *inputs,
    size_t input_count,
    struct vcs_zcode_attention_advisory_row_v1 *out_rows,
    size_t out_capacity,
    size_t *out_count);

/* Read-only CAS loaders for story.attention; verify exact canonical SHA3-256
 * root match and never write to disk or CAS. */
enum vcs_zcode_attention_advisory_error
vcs_zcode_attention_advisory_load_focus(
    const char *workspace, const uint8_t expected_root[32],
    struct vcs_zcode_focus_v1 *out);

enum vcs_zcode_attention_advisory_error
vcs_zcode_attention_advisory_load_bid(
    const char *workspace, const uint8_t expected_root[32],
    struct vcs_zcode_attention_bid_v1 *out);

enum vcs_zcode_attention_advisory_error
vcs_zcode_attention_advisory_load_heuristic(
    const char *workspace, const uint8_t expected_root[32],
    struct vcs_zcode_heuristic_v1 *out);

#endif /* ZCL_VCS_ZCODE_ATTENTION_ADVISORY_H */
