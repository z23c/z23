/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: Pure-integer advisory attention projection over Shared Focus,
 * StoryGraph, frontier attention bids, and zcl.forecast.v1 records. */
#include "vcs/zcode_attention_advisory.h"

#include "vcs/vcs_object.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

struct advisory_error_entry {
    enum vcs_zcode_attention_advisory_error error;
    const char *name;
};

static const struct advisory_error_entry advisory_error_table[] = {
    {VCS_ZCODE_ATTENTION_ADVISORY_OK, "ok"},
    {VCS_ZCODE_ATTENTION_ADVISORY_NULL, "null"},
    {VCS_ZCODE_ATTENTION_ADVISORY_ALIAS, "alias"},
    {VCS_ZCODE_ATTENTION_ADVISORY_CAPACITY, "capacity"},
    {VCS_ZCODE_ATTENTION_ADVISORY_AUTHORITY, "authority"},
    {VCS_ZCODE_ATTENTION_ADVISORY_BINDING, "binding"},
    {VCS_ZCODE_ATTENTION_ADVISORY_INVALID, "invalid"},
    {VCS_ZCODE_ATTENTION_ADVISORY_CAS, "cas"},
};

const char *vcs_zcode_attention_advisory_error_string(
    enum vcs_zcode_attention_advisory_error error)
{
    for (size_t i = 0;
         i < sizeof(advisory_error_table) / sizeof(advisory_error_table[0]);
         i++) {
        if (advisory_error_table[i].error == error)
            return advisory_error_table[i].name;
    }
    return "unknown";
}

struct advisory_span {
    const void *ptr;
    size_t len;
};

static bool advisory_mul_overflow(size_t count, size_t elem_size,
                                  size_t *bytes_out)
{
    if (count != 0u && elem_size > SIZE_MAX / count)
        return true;
    *bytes_out = count * elem_size;
    return false;
}

static bool advisory_pair_overlaps(struct advisory_span a,
                                   struct advisory_span b)
{
    if (!a.ptr || !b.ptr || a.len == 0u || b.len == 0u)
        return false;
    uintptr_t a0 = (uintptr_t)a.ptr;
    uintptr_t b0 = (uintptr_t)b.ptr;
    if (a0 > UINTPTR_MAX - a.len || b0 > UINTPTR_MAX - b.len)
        return true;
    uintptr_t a1 = a0 + a.len;
    uintptr_t b1 = b0 + b.len;
    return a0 < b1 && b0 < a1;
}

static bool advisory_load_alias(const char *workspace,
                                const uint8_t expected_root[32],
                                const void *out, size_t out_size)
{
    struct advisory_span sp_out = {out, out_size};
    return advisory_pair_overlaps(
               (struct advisory_span){expected_root, 32u}, sp_out) ||
        advisory_pair_overlaps(
            (struct advisory_span){workspace, strlen(workspace) + 1u},
            sp_out);
}

static bool advisory_root_is_zero(const uint8_t root[32])
{
    uint8_t agg = 0u;
    for (size_t i = 0; i < 32u; i++)
        agg |= root[i];
    return agg == 0u;
}

static size_t advisory_clamped_cap(size_t out_capacity)
{
    return out_capacity > VCS_ZCODE_ATTENTION_ADVISORY_MAX
        ? VCS_ZCODE_ATTENTION_ADVISORY_MAX
        : out_capacity;
}

static void advisory_zero_output(
    struct vcs_zcode_attention_advisory_row_v1 *out_rows,
    size_t out_capacity, size_t *out_count)
{
    size_t cap = advisory_clamped_cap(out_capacity);
    if (out_rows && cap > 0u)
        memset(out_rows, 0, cap * sizeof(*out_rows));
    if (out_count)
        *out_count = 0u;
}

static enum vcs_zcode_attention_advisory_error advisory_null_check(
    const struct vcs_zcode_focus_v1 *focus,
    const struct vcs_zcode_attention_bid_v1 *bids,
    const struct vcs_zcode_heuristic_v1 *heuristics,
    size_t bid_count,
    const size_t *frontier_indices,
    size_t frontier_count,
    const struct vcs_zcode_attention_advisory_input_v1 *inputs,
    size_t input_count,
    const struct vcs_zcode_attention_advisory_row_v1 *out_rows,
    size_t out_capacity,
    const size_t *out_count)
{
    if (!focus || !out_count)
        return VCS_ZCODE_ATTENTION_ADVISORY_NULL;
    if (bid_count != 0u && (!bids || !heuristics))
        return VCS_ZCODE_ATTENTION_ADVISORY_NULL;
    if (frontier_count != 0u && !frontier_indices)
        return VCS_ZCODE_ATTENTION_ADVISORY_NULL;
    if (input_count != 0u && !inputs)
        return VCS_ZCODE_ATTENTION_ADVISORY_NULL;
    if ((out_capacity != 0u || input_count != 0u) && !out_rows)
        return VCS_ZCODE_ATTENTION_ADVISORY_NULL;
    return VCS_ZCODE_ATTENTION_ADVISORY_OK;
}

static bool advisory_fixed_alias(
    const struct vcs_zcode_focus_v1 *focus,
    const struct vcs_zcode_attention_advisory_row_v1 *out_rows,
    size_t row_bytes, const size_t *out_count)
{
    struct advisory_span sp_count = {out_count, sizeof(*out_count)};
    struct advisory_span sp_focus = {focus, sizeof(*focus)};
    struct advisory_span sp_rows = {out_rows, row_bytes};
    return advisory_pair_overlaps(sp_count, sp_focus) ||
        advisory_pair_overlaps(sp_rows, sp_count) ||
        advisory_pair_overlaps(sp_rows, sp_focus);
}

static bool advisory_all_aliased(
    const struct vcs_zcode_focus_v1 *focus,
    const struct vcs_zcode_attention_bid_v1 *bids,
    const struct vcs_zcode_heuristic_v1 *heuristics,
    size_t bid_count,
    const size_t *frontier_indices,
    size_t frontier_count,
    const struct vcs_zcode_attention_advisory_input_v1 *inputs,
    size_t input_count,
    const struct vcs_zcode_attention_advisory_row_v1 *out_rows,
    size_t out_capacity,
    const size_t *out_count)
{
    size_t row_bytes = 0u, bid_bytes = 0u, heur_bytes = 0u;
    size_t fidx_bytes = 0u, in_bytes = 0u;
    if (advisory_mul_overflow(out_capacity, sizeof(*out_rows), &row_bytes) ||
        advisory_mul_overflow(bid_count, sizeof(*bids), &bid_bytes) ||
        advisory_mul_overflow(bid_count, sizeof(*heuristics), &heur_bytes) ||
        advisory_mul_overflow(frontier_count, sizeof(*frontier_indices),
                              &fidx_bytes) ||
        advisory_mul_overflow(input_count, sizeof(*inputs), &in_bytes))
        return true;
    if (advisory_fixed_alias(focus, out_rows, row_bytes, out_count))
        return true;
    struct advisory_span sp_count = {out_count, sizeof(*out_count)};
    struct advisory_span sp_rows = {out_rows, row_bytes};
    const struct advisory_span ins[4] = {
        {bids, bid_bytes},
        {heuristics, heur_bytes},
        {frontier_indices, fidx_bytes},
        {inputs, in_bytes},
    };
    for (size_t i = 0; i < 4u; i++) {
        if (advisory_pair_overlaps(sp_count, ins[i]) ||
            advisory_pair_overlaps(sp_rows, ins[i]))
            return true;
    }
    return false;
}

static bool advisory_index_in_frontier(size_t bid_index,
                                       const size_t *frontier_indices,
                                       size_t frontier_count)
{
    for (size_t i = 0; i < frontier_count; i++) {
        if (frontier_indices[i] == bid_index)
            return true;
    }
    return false;
}

static bool advisory_duplicate_row(
    const struct vcs_zcode_attention_advisory_row_v1 *staged,
    size_t staged_count, size_t bid_index, const uint8_t bid_root[32])
{
    for (size_t i = 0; i < staged_count; i++) {
        if (staged[i].bid_index == bid_index ||
            memcmp(staged[i].bid_root, bid_root, 32u) == 0)
            return true;
    }
    return false;
}

static enum vcs_zcode_attention_advisory_error advisory_check_forecasts(
    const struct vcs_zcode_forecast_v1
        forecasts[VCS_ZCODE_ATTENTION_ADVISORY_SLOTS])
{
    for (size_t s = 0; s < VCS_ZCODE_ATTENTION_ADVISORY_SLOTS; s++) {
        if (!forecasts[s].advisory_only || forecasts[s].may_execute ||
            forecasts[s].may_accept || forecasts[s].may_schedule)
            return VCS_ZCODE_ATTENTION_ADVISORY_AUTHORITY;
        enum vcs_zcode_forecast_error err =
            vcs_zcode_forecast_validate(&forecasts[s]);
        if (err == VCS_ZCODE_FORECAST_AUTHORITY)
            return VCS_ZCODE_ATTENTION_ADVISORY_AUTHORITY;
        if (err != VCS_ZCODE_FORECAST_OK)
            return VCS_ZCODE_ATTENTION_ADVISORY_INVALID;
    }
    return VCS_ZCODE_ATTENTION_ADVISORY_OK;
}

static enum vcs_zcode_attention_advisory_error advisory_check_forecast_roots(
    const struct vcs_zcode_forecast_v1
        forecasts[VCS_ZCODE_ATTENTION_ADVISORY_SLOTS],
    const uint8_t focus_root[32], const uint8_t story_graph_root[32],
    const uint8_t bid_root[32])
{
    for (size_t s = 0; s < VCS_ZCODE_ATTENTION_ADVISORY_SLOTS; s++) {
        if (memcmp(forecasts[s].focus_root, focus_root, 32u) != 0 ||
            memcmp(forecasts[s].story_graph_root, story_graph_root, 32u) != 0 ||
            memcmp(forecasts[s].attention_bid_root, bid_root, 32u) != 0)
            return VCS_ZCODE_ATTENTION_ADVISORY_BINDING;
    }
    return VCS_ZCODE_ATTENTION_ADVISORY_OK;
}

static uint32_t advisory_skill_bp(
    const struct vcs_zcode_attention_calibration_v1 *cal)
{
    if (!cal || cal->n_eff_bp == 0u || cal->bss_bp <= 0)
        return 0u;
    if (cal->bss_bp > (int32_t)VCS_ZCODE_ATTENTION_BASIS_POINTS_MAX)
        return VCS_ZCODE_ATTENTION_BASIS_POINTS_MAX;
    return (uint32_t)cal->bss_bp;
}

static void advisory_fill_row(
    const struct vcs_zcode_attention_advisory_input_v1 *in,
    const uint8_t bid_root[32],
    struct vcs_zcode_attention_advisory_row_v1 *row_out)
{
    uint16_t cpu = in->forecasts[VCS_ZCODE_ATTENTION_SLOT_CPU_SAVED].prob_bp;
    uint16_t unblock = in->forecasts[VCS_ZCODE_ATTENTION_SLOT_UNBLOCK].prob_bp;
    uint16_t cost =
        in->forecasts[VCS_ZCODE_ATTENTION_SLOT_MODEL_COST_EFF].prob_bp;
    uint16_t defect =
        in->forecasts[VCS_ZCODE_ATTENTION_SLOT_REVIEW_DEFECT].prob_bp;
    uint32_t guided =
        ((uint32_t)cpu + (uint32_t)unblock + (uint32_t)cost + (uint32_t)defect) /
        4u;
    uint32_t skill = advisory_skill_bp(&in->calibration);
    uint32_t rank_key = (guided * skill) / 10000u;

    memset(row_out, 0, sizeof(*row_out));
    row_out->bid_index = in->bid_index;
    memcpy(row_out->bid_root, bid_root, 32u);
    row_out->cpu_saved_bp = cpu;
    row_out->unblock_bp = unblock;
    row_out->model_cost_eff_bp = cost;
    row_out->review_defect_bp = defect;
    row_out->guided_bp = guided;
    row_out->skill_bp = skill;
    row_out->rank_key = rank_key;
    row_out->n_eff_bp = in->calibration.n_eff_bp;
    row_out->bss_bp = in->calibration.bss_bp;
    row_out->advisory_only = true;
    row_out->may_execute = false;
    row_out->may_accept = false;
    row_out->may_schedule = false;
}

static enum vcs_zcode_attention_advisory_error advisory_project_one(
    const struct vcs_zcode_focus_v1 *focus,
    const uint8_t focus_root[32],
    const struct vcs_zcode_attention_bid_v1 *bids,
    const struct vcs_zcode_heuristic_v1 *heuristics,
    size_t bid_count,
    const size_t *frontier_indices,
    size_t frontier_count,
    const struct vcs_zcode_attention_advisory_input_v1 *in,
    const struct vcs_zcode_attention_advisory_row_v1 *staged,
    size_t staged_count,
    struct vcs_zcode_attention_advisory_row_v1 *row_out)
{
    enum vcs_zcode_attention_advisory_error err =
        advisory_check_forecasts(in->forecasts);
    if (err != VCS_ZCODE_ATTENTION_ADVISORY_OK)
        return err;

    if (in->bid_index >= bid_count ||
        !advisory_index_in_frontier(in->bid_index, frontier_indices,
                                    frontier_count))
        return VCS_ZCODE_ATTENTION_ADVISORY_BINDING;

    const struct vcs_zcode_attention_bid_v1 *bid = &bids[in->bid_index];
    const struct vcs_zcode_heuristic_v1 *heuristic = &heuristics[in->bid_index];

    if ((bid->observed_metrics & VCS_ZCODE_ATTENTION_METRIC_COST) == 0u ||
        in->forecasts[VCS_ZCODE_ATTENTION_SLOT_UNBLOCK].prob_bp !=
            bid->blocker_relief_bp)
        return VCS_ZCODE_ATTENTION_ADVISORY_BINDING;

    enum vcs_zcode_attention_error berr =
        vcs_zcode_attention_bid_validate_for_focus(bid, heuristic, focus);
    if (berr == VCS_ZCODE_ATTENTION_BINDING)
        return VCS_ZCODE_ATTENTION_ADVISORY_BINDING;
    if (berr != VCS_ZCODE_ATTENTION_OK)
        return VCS_ZCODE_ATTENTION_ADVISORY_INVALID;

    uint8_t bid_root[32];
    if (vcs_zcode_attention_bid_root(bid, bid_root) != VCS_ZCODE_ATTENTION_OK)
        return VCS_ZCODE_ATTENTION_ADVISORY_INVALID;
    if (advisory_duplicate_row(staged, staged_count, in->bid_index, bid_root))
        return VCS_ZCODE_ATTENTION_ADVISORY_BINDING;

    err = advisory_check_forecast_roots(in->forecasts, focus_root,
                                        focus->story_graph_root, bid_root);
    if (err != VCS_ZCODE_ATTENTION_ADVISORY_OK)
        return err;

    advisory_fill_row(in, bid_root, row_out);
    return VCS_ZCODE_ATTENTION_ADVISORY_OK;
}

static bool advisory_row_before(
    const struct vcs_zcode_attention_advisory_row_v1 *left,
    const struct vcs_zcode_attention_advisory_row_v1 *right)
{
    if (left->rank_key != right->rank_key)
        return left->rank_key > right->rank_key;
    return memcmp(left->bid_root, right->bid_root, 32u) < 0;
}

static void advisory_sort_rows(
    struct vcs_zcode_attention_advisory_row_v1 *rows, size_t count)
{
    for (size_t i = 1u; i < count; i++) {
        struct vcs_zcode_attention_advisory_row_v1 key = rows[i];
        size_t j = i;
        while (j > 0u && advisory_row_before(&key, &rows[j - 1u])) {
            rows[j] = rows[j - 1u];
            j--;
        }
        rows[j] = key;
    }
}

static bool advisory_frontier_indices_valid(const size_t *frontier_indices,
                                            size_t frontier_count,
                                            size_t bid_count)
{
    for (size_t i = 0; i < frontier_count; i++) {
        if (frontier_indices[i] >= bid_count)
            return false;
        for (size_t j = 0; j < i; j++) {
            if (frontier_indices[j] == frontier_indices[i])
                return false;
        }
    }
    return true;
}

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
    size_t *out_count)
{
    enum vcs_zcode_attention_advisory_error err = advisory_null_check(
        focus, bids, heuristics, bid_count, frontier_indices, frontier_count,
        inputs, input_count, out_rows, out_capacity, out_count);
    if (err != VCS_ZCODE_ATTENTION_ADVISORY_OK)
        return err;

    if (advisory_all_aliased(focus, bids, heuristics, bid_count,
                             frontier_indices, frontier_count, inputs,
                             input_count, out_rows, out_capacity, out_count))
        return VCS_ZCODE_ATTENTION_ADVISORY_ALIAS;

    if (bid_count > VCS_ZCODE_ATTENTION_FRONTIER_MAX_BIDS ||
        frontier_count > VCS_ZCODE_ATTENTION_FRONTIER_MAX_BIDS ||
        input_count > VCS_ZCODE_ATTENTION_ADVISORY_MAX ||
        out_capacity < input_count) {
        *out_count = 0u;
        return VCS_ZCODE_ATTENTION_ADVISORY_CAPACITY;
    }

    uint8_t focus_root[32];
    if (vcs_zcode_focus_root(focus, focus_root) != VCS_ZCODE_FOCUS_OK) {
        advisory_zero_output(out_rows, out_capacity, out_count);
        return VCS_ZCODE_ATTENTION_ADVISORY_INVALID;
    }

    if (!advisory_frontier_indices_valid(frontier_indices, frontier_count,
                                         bid_count)) {
        advisory_zero_output(out_rows, out_capacity, out_count);
        return VCS_ZCODE_ATTENTION_ADVISORY_BINDING;
    }

    struct vcs_zcode_attention_advisory_row_v1
        staged[VCS_ZCODE_ATTENTION_ADVISORY_MAX];
    memset(staged, 0, sizeof(staged));

    for (size_t i = 0; i < input_count; i++) {
        err = advisory_project_one(focus, focus_root, bids, heuristics,
                                   bid_count, frontier_indices, frontier_count,
                                   &inputs[i], staged, i, &staged[i]);
        if (err != VCS_ZCODE_ATTENTION_ADVISORY_OK) {
            advisory_zero_output(out_rows, out_capacity, out_count);
            return err;
        }
    }

    advisory_sort_rows(staged, input_count);
    advisory_zero_output(out_rows, out_capacity, out_count);
    if (input_count > 0u)
        memcpy(out_rows, staged, input_count * sizeof(*out_rows));
    *out_count = input_count;
    return VCS_ZCODE_ATTENTION_ADVISORY_OK;
}

enum vcs_zcode_attention_advisory_error
vcs_zcode_attention_advisory_load_focus(
    const char *workspace, const uint8_t expected_root[32],
    struct vcs_zcode_focus_v1 *out)
{
    if (!workspace || !workspace[0] || !expected_root || !out)
        return VCS_ZCODE_ATTENTION_ADVISORY_NULL;
    if (advisory_load_alias(workspace, expected_root, out, sizeof(*out)))
        return VCS_ZCODE_ATTENTION_ADVISORY_ALIAS;
    memset(out, 0, sizeof(*out));
    if (advisory_root_is_zero(expected_root))
        return VCS_ZCODE_ATTENTION_ADVISORY_BINDING;

    uint8_t *wire = NULL;
    size_t wire_len = 0u;
    if (vcs_object_load_raw_bounded(workspace, expected_root,
                                    VCS_ZCODE_FOCUS_WIRE_BYTES,
                                    &wire, &wire_len) != 0)
        return VCS_ZCODE_ATTENTION_ADVISORY_CAS;

    struct vcs_zcode_focus_v1 parsed;
    uint8_t derived[32];
    bool ok = vcs_zcode_focus_parse(wire, wire_len, &parsed) ==
                  VCS_ZCODE_FOCUS_OK &&
              vcs_zcode_focus_root(&parsed, derived) == VCS_ZCODE_FOCUS_OK &&
              memcmp(derived, expected_root, 32u) == 0;
    free(wire);
    if (!ok)
        return VCS_ZCODE_ATTENTION_ADVISORY_BINDING;
    *out = parsed;
    return VCS_ZCODE_ATTENTION_ADVISORY_OK;
}

enum vcs_zcode_attention_advisory_error
vcs_zcode_attention_advisory_load_bid(
    const char *workspace, const uint8_t expected_root[32],
    struct vcs_zcode_attention_bid_v1 *out)
{
    if (!workspace || !workspace[0] || !expected_root || !out)
        return VCS_ZCODE_ATTENTION_ADVISORY_NULL;
    if (advisory_load_alias(workspace, expected_root, out, sizeof(*out)))
        return VCS_ZCODE_ATTENTION_ADVISORY_ALIAS;
    memset(out, 0, sizeof(*out));
    if (advisory_root_is_zero(expected_root))
        return VCS_ZCODE_ATTENTION_ADVISORY_BINDING;

    uint8_t *wire = NULL;
    size_t wire_len = 0u;
    if (vcs_object_load_raw_bounded(workspace, expected_root,
                                    VCS_ZCODE_ATTENTION_BID_WIRE_BYTES,
                                    &wire, &wire_len) != 0)
        return VCS_ZCODE_ATTENTION_ADVISORY_CAS;

    struct vcs_zcode_attention_bid_v1 parsed;
    uint8_t derived[32];
    bool ok = vcs_zcode_attention_bid_parse(wire, wire_len, &parsed) ==
                  VCS_ZCODE_ATTENTION_OK &&
              vcs_zcode_attention_bid_root(&parsed, derived) ==
                  VCS_ZCODE_ATTENTION_OK &&
              memcmp(derived, expected_root, 32u) == 0;
    free(wire);
    if (!ok)
        return VCS_ZCODE_ATTENTION_ADVISORY_BINDING;
    *out = parsed;
    return VCS_ZCODE_ATTENTION_ADVISORY_OK;
}

enum vcs_zcode_attention_advisory_error
vcs_zcode_attention_advisory_load_heuristic(
    const char *workspace, const uint8_t expected_root[32],
    struct vcs_zcode_heuristic_v1 *out)
{
    if (!workspace || !workspace[0] || !expected_root || !out)
        return VCS_ZCODE_ATTENTION_ADVISORY_NULL;
    if (advisory_load_alias(workspace, expected_root, out, sizeof(*out)))
        return VCS_ZCODE_ATTENTION_ADVISORY_ALIAS;
    memset(out, 0, sizeof(*out));
    if (advisory_root_is_zero(expected_root))
        return VCS_ZCODE_ATTENTION_ADVISORY_BINDING;

    uint8_t *wire = NULL;
    size_t wire_len = 0u;
    if (vcs_object_load_raw_bounded(workspace, expected_root,
                                    VCS_ZCODE_HEURISTIC_WIRE_BYTES,
                                    &wire, &wire_len) != 0)
        return VCS_ZCODE_ATTENTION_ADVISORY_CAS;

    struct vcs_zcode_heuristic_v1 parsed;
    uint8_t derived[32];
    bool ok = vcs_zcode_heuristic_parse(wire, wire_len, &parsed) ==
                  VCS_ZCODE_ATTENTION_OK &&
              vcs_zcode_heuristic_root(&parsed, derived) ==
                  VCS_ZCODE_ATTENTION_OK &&
              memcmp(derived, expected_root, 32u) == 0;
    free(wire);
    if (!ok)
        return VCS_ZCODE_ATTENTION_ADVISORY_BINDING;
    *out = parsed;
    return VCS_ZCODE_ATTENTION_ADVISORY_OK;
}
