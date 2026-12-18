/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "ztb_internal.h"

#include <math.h>
#include <string.h>

static bool box_ok(const ztb_aabb *box)
{
    if (!box) return true;
    for (unsigned axis = 0; axis < 3; ++axis)
        if (!isfinite(box->min[axis]) || !isfinite(box->max[axis]) ||
            box->min[axis] > box->max[axis])
            return false;
    return true;
}

static bool boxes_hit(const ztb_aabb *target, const ztb_aabb *box, double margin)
{
    if (!box) return false;
    for (unsigned axis = 0; axis < 3; ++axis)
        if (target->min[axis] > box->max[axis] + margin ||
            target->max[axis] < box->min[axis] - margin)
            return false;
    return true;
}

static bool target_hit(const ztb_aabb *target, const ztb_aabb *old_box,
                       const ztb_aabb *new_box, double margin)
{
    return boxes_hit(target, old_box, margin) || boxes_hit(target, new_box, margin);
}

static bool bounds_ok(const ztb_aabb *bounds, size_t count)
{
    for (size_t i = 0; i < count; ++i)
        if (!box_ok(&bounds[i])) return false;
    return true;
}

static bool input_aliases(const ztb_bake *b, const ztb_aabb *bounds,
                          size_t count, const ztb_aabb *old_box,
                          const ztb_aabb *new_box, const size_t *dirty_count)
{
    size_t bytes = count * sizeof *bounds;
    size_t old_bytes = old_box ? sizeof *old_box : 0;
    size_t new_bytes = new_box ? sizeof *new_box : 0;
    return ztb_state_aliases(b, bounds, bytes) ||
           ztb_state_aliases(b, old_box, old_bytes) ||
           ztb_state_aliases(b, new_box, new_bytes) ||
           ztb_state_aliases(b, dirty_count, sizeof *dirty_count) ||
           ztb_overlap(dirty_count, sizeof *dirty_count, bounds, bytes) ||
           ztb_overlap(dirty_count, sizeof *dirty_count, old_box, old_bytes) ||
           ztb_overlap(dirty_count, sizeof *dirty_count, new_box, new_bytes);
}

static ztb_status input_ok(const ztb_bake *b, const ztb_aabb *bounds,
                           size_t count, const ztb_aabb *old_box,
                           const ztb_aabb *new_box, double margin,
                           const size_t *dirty_count)
{
    if (!bounds || (!old_box && !new_box) || !dirty_count) return ZTB_ERR_ARG;
    if (count != b->target_count) return ZTB_ERR_CAPACITY;
    if (!isfinite(margin) || margin < 0.0 || !box_ok(old_box) ||
        !box_ok(new_box) || !bounds_ok(bounds, count))
        return ZTB_ERR_VALUE;
    if (input_aliases(b, bounds, count, old_box, new_box, dirty_count))
        return ZTB_ERR_ALIAS;
    return ZTB_OK;
}

static void clear_target(ztb_bake *b, uint32_t tile_id)
{
    for (size_t i = 0; i < b->unit_count; ++i) {
        ztb_unit *u = &b->units[i];
        if (u->key.tile_id != tile_id) continue;
        b->admitted_count -= b->store.admitted[i];
        b->store.admitted[i] = 0;
        memset(b->store.rgb + u->offset * 3, 0,
               (size_t)u->element_count * 3 * sizeof *b->store.rgb);
        memset(b->store.counts + u->offset, 0,
               (size_t)u->element_count * sizeof *b->store.counts);
    }
    b->store.dirty[tile_id] = 1;
}

static uint64_t hash_coordinate(uint64_t hash, double value)
{
    return ztb_hash_double(hash, value == 0.0 ? 0.0 : value);
}

static uint64_t hash_box(uint64_t hash, const ztb_aabb *box)
{
    hash = ztb_hash_u64(hash, box != NULL);
    if (!box) return hash;
    for (unsigned axis = 0; axis < 3; ++axis) {
        hash = hash_coordinate(hash, box->min[axis]);
        hash = hash_coordinate(hash, box->max[axis]);
    }
    return hash;
}

static uint64_t next_config(const ztb_bake *b, uint64_t hash, size_t hits)
{
    hash = ztb_hash_u64(hash, hits);
    hash ^= hash >> 29;
    hash *= UINT64_C(0x9e3779b97f4a7c15);
    hash ^= hash >> 32;
    return hash == b->job.light_config_hash ? hash + 1 : hash;
}

static size_t dirty_total(const ztb_bake *b)
{
    size_t count = 0;
    for (size_t i = 0; i < b->target_count; ++i) count += b->store.dirty[i] != 0;
    return count;
}

ztb_status ztb_invalidate(ztb_bake *bake, const ztb_aabb *bounds,
                          size_t bounds_count, const ztb_aabb *old_box,
                          const ztb_aabb *new_box, double bounce_margin,
                          uint64_t change_tag, size_t *dirty_count)
{
    if (!ztb_ready(bake)) return ZTB_ERR_STATE;
    ztb_status status = input_ok(bake, bounds, bounds_count, old_box, new_box,
                                 bounce_margin, dirty_count);
    if (status != ZTB_OK) return status;
    /* The job includes the previous config. Bounds indices are sorted tile IDs. */
    uint64_t hash = ztb_hash_job(UINT64_C(14695981039346656037), &bake->job);
    hash = ztb_hash_u64(hash, change_tag);
    hash = hash_box(hash, old_box);
    hash = hash_box(hash, new_box);
    hash = hash_coordinate(hash, bounce_margin);
    size_t hits = 0;
    for (size_t i = 0; i < bounds_count; ++i) {
        if (!target_hit(&bounds[i], old_box, new_box, bounce_margin)) continue;
        hash = ztb_hash_u64(hash, i);
        ++hits;
        clear_target(bake, (uint32_t)i);
    }
    if (!hits) {
        *dirty_count = dirty_total(bake);
        return ZTB_OK;
    }
    uint64_t config = next_config(bake, hash, hits);
    bake->job.light_config_hash = config;
    for (size_t i = 0; i < bake->unit_count; ++i)
        bake->units[i].key.light_config_hash = config;
    *dirty_count = dirty_total(bake);
    return ZTB_OK;
}
