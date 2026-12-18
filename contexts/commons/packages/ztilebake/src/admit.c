/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "ztb_internal.h"

#include <math.h>
#include <string.h>

static ztb_status range_check(const ztb_bake *b, const ztb_key *key)
{
    if (key->tile_id >= b->target_count) return ZTB_ERR_TILE;
    if (!key->sample_count || key->sample_start >= b->job.total_samples ||
        key->sample_count > b->job.total_samples - key->sample_start)
        return ZTB_ERR_RANGE;
    return ZTB_OK;
}

static ztb_status prior_range(const ztb_bake *b, const ztb_key *key)
{
    uint64_t end = key->sample_start + key->sample_count;
    for (size_t i = 0; i < b->unit_count; ++i) {
        const ztb_key *old = &b->units[i].key;
        if (!b->store.admitted[i] || old->tile_id != key->tile_id) continue;
        if (old->sample_start == key->sample_start &&
            old->sample_count == key->sample_count)
            return ZTB_ERR_DUPLICATE;
        uint64_t old_end = old->sample_start + old->sample_count;
        if (key->sample_start < old_end && old->sample_start < end)
            return ZTB_ERR_OVERLAP;
    }
    return ZTB_OK;
}

static size_t find_unit(const ztb_bake *b, const ztb_key *key)
{
    size_t i = 0;
    while (i < b->unit_count && !ztb_key_equal(&b->units[i].key, key)) ++i;
    return i;
}

static bool input_aliases(const ztb_bake *b, const ztb_result *r,
                          const ztb_unit *u)
{
    size_t rgb_bytes = (size_t)u->element_count * 3 * sizeof *r->rgb_sum;
    size_t count_bytes = (size_t)u->element_count * sizeof *r->sample_counts;
    const ztb_span input[] = {{r->rgb_sum, rgb_bytes},
                              {r->sample_counts, count_bytes}};
    return ztb_any_overlap(input, 2) ||
           ztb_state_aliases(b, r, sizeof *r) ||
           ztb_state_aliases(b, r->rgb_sum, rgb_bytes) ||
           ztb_state_aliases(b, r->sample_counts, count_bytes);
}

static bool values_ok(const ztb_result *r, const ztb_unit *u)
{
    for (size_t e = 0; e < u->element_count; ++e) {
        uint64_t count = r->sample_counts[e];
        if (count > u->key.sample_count) return false;
        for (unsigned c = 0; c < 3; ++c) {
            double value = r->rgb_sum[e * 3 + c];
            if (!isfinite(value) || value < 0.0 || (!count && value != 0.0))
                return false;
        }
    }
    return true;
}

static ztb_status check_result(const ztb_bake *b, const ztb_result *r,
                               size_t *index)
{
    if (r->key.world_root_hash != b->job.world_root_hash ||
        r->key.light_config_hash != b->job.light_config_hash ||
        r->key.integrator_version != b->job.integrator_version)
        return ZTB_ERR_MISMATCH;
    ztb_status status = range_check(b, &r->key);
    if (status != ZTB_OK) return status;
    status = prior_range(b, &r->key);
    if (status != ZTB_OK) return status;
    size_t i = find_unit(b, &r->key);
    if (i == b->unit_count) return ZTB_ERR_RANGE;
    const ztb_unit *u = &b->units[i];
    if (r->element_count != u->element_count) return ZTB_ERR_RANGE;
    if (input_aliases(b, r, u)) return ZTB_ERR_ALIAS;
    if (!values_ok(r, u)) return ZTB_ERR_VALUE;
    *index = i;
    return ZTB_OK;
}

static bool target_complete(const ztb_bake *b, uint32_t tile_id)
{
    for (size_t i = 0; i < b->unit_count; ++i)
        if (b->units[i].key.tile_id == tile_id && !b->store.admitted[i])
            return false;
    return true;
}

ztb_status ztb_admit(ztb_bake *bake, const ztb_result *result)
{
    if (!bake || !result || !result->rgb_sum || !result->sample_counts)
        return ZTB_ERR_ARG;
    if (!ztb_ready(bake)) return ZTB_ERR_STATE;
    size_t index;
    ztb_status status = check_result(bake, result, &index);
    if (status != ZTB_OK) return status;
    const ztb_unit *u = &bake->units[index];
    memcpy(bake->store.rgb + u->offset * 3, result->rgb_sum,
           (size_t)u->element_count * 3 * sizeof *result->rgb_sum);
    memcpy(bake->store.counts + u->offset, result->sample_counts,
           (size_t)u->element_count * sizeof *result->sample_counts);
    bake->store.admitted[index] = 1;
    ++bake->admitted_count;
    bake->store.dirty[u->key.tile_id] = !target_complete(bake, u->key.tile_id);
    return ZTB_OK;
}
