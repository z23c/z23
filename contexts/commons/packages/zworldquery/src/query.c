/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

#include <float.h>
#include <math.h>

static void offer_entity(zwq_index *index, uint32_t slot, struct zwq_filter filter,
                         const double *ref, struct zwq_hit *out, size_t capacity,
                         size_t *count)
{
    struct zwq_entity *e = &index->entities[slot];
    if (!zwq_matches(e, filter))
        return;
    struct zwq_hit hit = {
        .handle = e->handle,
        .distance2 = ref ? zwq_distance2(e->bounds, ref[0], ref[1], ref[2]) : 0.0,
        .tag = e->tag
    };
    zwq_hit_offer(out, capacity, count, hit);
}

static int rarest_component(const zwq_index *index, uint64_t mask)
{
    int best = -1;
    uint32_t count = UINT32_MAX;
    for (unsigned bit = 0; bit < 64; ++bit) {
        if (!(mask & (UINT64_C(1) << bit)))
            continue;
        if (index->component_count[bit] < count) {
            count = index->component_count[bit];
            best = (int)bit;
        }
    }
    return best;
}

enum zcontract_err zwq_query_components(zwq_index *index,
                                        struct zwq_filter filter,
                                        struct zwq_hit *out, size_t capacity,
                                        size_t *out_count)
{
    if (!zwq_output_ok(index, out, capacity, sizeof *out, out_count))
        return ZCONTRACT_INVALID_ARG;
    size_t count = 0;
    int bit = rarest_component(index, filter.required_mask);
    if (bit >= 0) {
        uint32_t at = index->component_head[bit];
        while (at != ZWQ_NIL) {
            offer_entity(index, at, filter, NULL, out, capacity, &count);
            at = index->entities[at].component_next[bit];
        }
    } else if (!filter.required_mask) {
        for (uint32_t at = 0; at < index->entity_capacity; ++at)
            if (index->entities[at].active)
                offer_entity(index, at, filter, NULL, out, capacity, &count);
    }
    *out_count = count;
    return ZCONTRACT_OK;
}

static void scan_cell(zwq_index *index, zcell_coord cell, uint64_t epoch,
                      struct zwq_filter filter, struct zcol_aabb box,
                      struct zcol_sphere sphere, bool use_sphere, double ref[3],
                      struct zwq_hit *out, size_t capacity, size_t *count)
{
    uint32_t at = index->buckets[zwq_cell_hash(index, cell)].head;
    while (at != ZWQ_NIL) {
        struct zwq_cell_link *link = &index->links[at];
        at = link->bucket_next;
        if (!zwq_same_coord(link->cell, cell))
            continue;
        struct zwq_entity *e = &index->entities[link->entity];
        if (e->visit_mark == epoch)
            continue;
        e->visit_mark = epoch;
        if (!zwq_matches(e, filter))
            continue;
        bool hit = use_sphere ? zwq_sphere_overlap(sphere, e->bounds)
                              : zwq_overlap(box, e->bounds);
        if (hit)
            offer_entity(index, link->entity, filter, ref, out, capacity, count);
    }
}

static bool spatial_bounds(struct zcol_aabb box, struct zcol_sphere sphere,
                           bool use_sphere, double min[3], double max[3],
                           double ref[3])
{
    if (use_sphere) {
        if (!isfinite(sphere.center.x) || !isfinite(sphere.center.y) ||
            !isfinite(sphere.center.z) || !isfinite(sphere.radius) || sphere.radius < 0)
            return false;
        double center[3] = {sphere.center.x, sphere.center.y, sphere.center.z};
        for (unsigned i = 0; i < 3; ++i) {
            min[i] = center[i] - sphere.radius;
            max[i] = center[i] + sphere.radius;
            ref[i] = center[i];
        }
    } else {
        if (!zwq_aabb_valid(box))
            return false;
        double lo[3] = {box.min.x, box.min.y, box.min.z};
        double hi[3] = {box.max.x, box.max.y, box.max.z};
        for (unsigned i = 0; i < 3; ++i) {
            min[i] = lo[i];
            max[i] = hi[i];
            ref[i] = lo[i] + 0.5 * (hi[i] - lo[i]);
        }
    }
    return true;
}

static enum zcontract_err spatial(zwq_index *index, struct zcol_aabb box,
                                  struct zcol_sphere sphere, bool use_sphere,
                                  struct zwq_filter filter, struct zwq_hit *out,
                                  size_t capacity, size_t *out_count)
{
    double min[3], max[3], ref[3];
    if (!zwq_output_ok(index, out, capacity, sizeof *out, out_count) ||
        !spatial_bounds(box, sphere, use_sphere, min, max, ref))
        return ZCONTRACT_INVALID_ARG;
    zcell_coord lo, hi;
    uint64_t cells;
    enum zcontract_err status = zwq_range6(index, min, max, &lo, &hi, &cells);
    if (status != ZCONTRACT_OK)
        return status;
    if (cells > ZWQ_QUERY_CELL_LIMIT)
        return ZCONTRACT_OUT_OF_RANGE;
    uint64_t epoch = zwq_begin_query(index);
    size_t count = 0;
    for (int64_t x = lo.x; x <= hi.x; ++x)
        for (int64_t y = lo.y; y <= hi.y; ++y)
            for (int64_t z = lo.z; z <= hi.z; ++z)
                scan_cell(index, (zcell_coord){x, y, z}, epoch, filter, box,
                          sphere, use_sphere, ref, out, capacity, &count);
    *out_count = count;
    return ZCONTRACT_OK;
}

enum zcontract_err zwq_query_aabb(zwq_index *index, struct zcol_aabb box,
                                  struct zwq_filter filter, struct zwq_hit *out,
                                  size_t capacity, size_t *out_count)
{
    return spatial(index, box, (struct zcol_sphere){0}, false, filter, out,
                   capacity, out_count);
}

enum zcontract_err zwq_query_sphere(zwq_index *index, struct zcol_sphere sphere,
                                    struct zwq_filter filter, struct zwq_hit *out,
                                    size_t capacity, size_t *out_count)
{
    return spatial(index, (struct zcol_aabb){0}, sphere, true, filter, out,
                   capacity, out_count);
}

enum zcontract_err zwq_query_nearest(zwq_index *index, struct zcol_vec3 center,
                                     float radius, struct zwq_filter filter,
                                     struct zwq_hit *out, size_t k,
                                     size_t *out_count)
{
    struct zcol_sphere sphere = {.center = center, .radius = radius};
    return spatial(index, (struct zcol_aabb){0}, sphere, true, filter, out, k,
                   out_count);
}

static bool cell_float_bounds(const zwq_index *index, zcell_coord cell,
                              struct zcol_aabb *box)
{
    double lo[3] = {cell.x * index->cell_size, cell.y * index->cell_size,
                    cell.z * index->cell_size};
    double hi[3] = {lo[0] + index->cell_size, lo[1] + index->cell_size,
                    lo[2] + index->cell_size};
    for (unsigned i = 0; i < 3; ++i)
        if (lo[i] < -FLT_MAX || lo[i] > FLT_MAX || hi[i] < -FLT_MAX || hi[i] > FLT_MAX)
            return false;
    *box = (struct zcol_aabb){
        {(float)lo[0], (float)lo[1], (float)lo[2]},
        {(float)hi[0], (float)hi[1], (float)hi[2]}
    };
    return true;
}

enum zcontract_err zwq_query_cell(zwq_index *index, zcell_coord cell,
                                  struct zwq_filter filter, struct zwq_hit *out,
                                  size_t capacity, size_t *out_count)
{
    if (!zwq_ready(index))
        return ZCONTRACT_INVALID_ARG;
    struct zcol_aabb box;
    if (!cell_float_bounds(index, cell, &box))
        return ZCONTRACT_OUT_OF_RANGE;
    return spatial(index, box, (struct zcol_sphere){0}, false, filter, out,
                   capacity, out_count);
}
