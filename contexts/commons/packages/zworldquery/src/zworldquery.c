/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

#include <math.h>

bool zwq_disjoint(const void *a, size_t a_bytes, const void *b, size_t b_bytes)
{
    if (!a_bytes || !b_bytes)
        return true;
    if (!a || !b)
        return false;
    uintptr_t ap = (uintptr_t)a, bp = (uintptr_t)b;
    return ap < bp ? bp - ap >= a_bytes : ap - bp >= b_bytes;
}

static bool product_ok(size_t count, size_t size)
{
    return count <= SIZE_MAX / size;
}

static bool storage_ready(const zwq_index *index)
{
    if (!index->entities || !index->links || !index->buckets || !index->handle_buckets)
        return false;
    if (!index->entity_capacity || !index->link_capacity ||
        !index->bucket_count || !index->handle_bucket_count)
        return false;
    return product_ok(index->entity_capacity, sizeof *index->entities) &&
           product_ok(index->link_capacity, sizeof *index->links) &&
           product_ok(index->bucket_count, sizeof *index->buckets) &&
           product_ok(index->handle_bucket_count, sizeof *index->handle_buckets);
}

bool zwq_ready(const zwq_index *index)
{
    return index && index->magic == ZWQ_MAGIC && storage_ready(index) &&
           index->entity_count <= index->entity_capacity &&
           index->link_count <= index->link_capacity &&
           isfinite(index->cell_size) && index->cell_size > 0.0;
}

bool zwq_external(const zwq_index *index, const void *ptr, size_t bytes)
{
    if (!ptr || !bytes || !zwq_ready(index))
        return false;
    return zwq_disjoint(ptr, bytes, index, sizeof *index) &&
           zwq_disjoint(ptr, bytes, index->entities,
                        index->entity_capacity * sizeof *index->entities) &&
           zwq_disjoint(ptr, bytes, index->links,
                        index->link_capacity * sizeof *index->links) &&
           zwq_disjoint(ptr, bytes, index->buckets,
                        index->bucket_count * sizeof *index->buckets) &&
           zwq_disjoint(ptr, bytes, index->handle_buckets,
                        index->handle_bucket_count * sizeof *index->handle_buckets);
}

bool zwq_output_ok(const zwq_index *index, const void *out, size_t capacity,
                   size_t element_size, const size_t *out_count)
{
    if (!zwq_ready(index) || !out || !out_count || !capacity ||
        capacity > SIZE_MAX / element_size)
        return false;
    size_t bytes = capacity * element_size;
    return zwq_external(index, out, bytes) &&
           zwq_external(index, out_count, sizeof *out_count) &&
           zwq_disjoint(out, bytes, out_count, sizeof *out_count);
}

bool zwq_aabb_valid(struct zcol_aabb box)
{
    return isfinite(box.min.x) && isfinite(box.min.y) && isfinite(box.min.z) &&
           isfinite(box.max.x) && isfinite(box.max.y) && isfinite(box.max.z) &&
           box.min.x <= box.max.x && box.min.y <= box.max.y &&
           box.min.z <= box.max.z;
}

bool zwq_overlap(struct zcol_aabb a, struct zcol_aabb b)
{
    if (zwq_strict_box(a) && zwq_strict_box(b)) {
        struct zcol_contact contact;
        return zcol_aabb_test(a, b, &contact);
    }
    return a.min.x <= b.max.x && b.min.x <= a.max.x &&
           a.min.y <= b.max.y && b.min.y <= a.max.y &&
           a.min.z <= b.max.z && b.min.z <= a.max.z;
}

static double axis_distance(double value, double lo, double hi)
{
    if (value < lo)
        return lo - value;
    return value > hi ? value - hi : 0.0;
}

double zwq_distance2(struct zcol_aabb b, double x, double y, double z)
{
    double dx = axis_distance(x, b.min.x, b.max.x);
    double dy = axis_distance(y, b.min.y, b.max.y);
    double dz = axis_distance(z, b.min.z, b.max.z);
    return dx * dx + dy * dy + dz * dz;
}

bool zwq_sphere_overlap(struct zcol_sphere s, struct zcol_aabb b)
{
    double radius = s.radius;
    return zwq_distance2(b, s.center.x, s.center.y, s.center.z) <= radius * radius;
}

bool zwq_matches(const struct zwq_entity *e, struct zwq_filter f)
{
    if ((e->component_mask & f.required_mask) != f.required_mask ||
        (e->component_mask & f.excluded_mask) != 0)
        return false;
    return !f.layer_mask || (e->layer_mask & f.layer_mask) != 0;
}

zcell_config zwq_grid_config(const zwq_index *index)
{
    double size = index->cell_size;
    return (zcell_config){
        .cell_size = size, .active_radius = size, .load_radius = 2.0 * size,
        .unload_radius = 3.0 * size, .prefetch_lead = 0.0,
        .lookahead_seconds = 0.0, .max_budget_bytes = 1
    };
}

enum zcontract_err zwq_coord_point(const zwq_index *index, double x, double y,
                                   double z, zcell_coord *out)
{
    zcell_config config = zwq_grid_config(index);
    int status = zcell_coord_of(&config, (zcell_vec3){x, y, z}, out);
    if (status == ZCELL_OK)
        return ZCONTRACT_OK;
    return status == ZCELL_ERR_ARG ? ZCONTRACT_INVALID_ARG : ZCONTRACT_OUT_OF_RANGE;
}

static uint64_t axis_span(int64_t lo, int64_t hi)
{
    return (uint64_t)(hi - lo) + 1;
}

static uint64_t span_product(zcell_coord lo, zcell_coord hi)
{
    uint64_t total = 1;
    int64_t lows[3] = {lo.x, lo.y, lo.z};
    int64_t highs[3] = {hi.x, hi.y, hi.z};
    for (unsigned i = 0; i < 3; ++i) {
        uint64_t span = axis_span(lows[i], highs[i]);
        if (total > UINT64_MAX / span)
            return UINT64_MAX;
        total *= span;
    }
    return total;
}

enum zcontract_err zwq_range6(const zwq_index *index, const double min[3],
                              const double max[3], zcell_coord *cell_min,
                              zcell_coord *cell_max, uint64_t *cell_count)
{
    enum zcontract_err status = zwq_coord_point(index, min[0], min[1], min[2], cell_min);
    if (status != ZCONTRACT_OK)
        return status;
    status = zwq_coord_point(index, max[0], max[1], max[2], cell_max);
    if (status != ZCONTRACT_OK)
        return status;
    *cell_count = span_product(*cell_min, *cell_max);
    return ZCONTRACT_OK;
}

enum zcontract_err zwq_range(const zwq_index *index, struct zcol_aabb box,
                             zcell_coord *cell_min, zcell_coord *cell_max,
                             uint64_t *cell_count)
{
    double min[3] = {box.min.x, box.min.y, box.min.z};
    double max[3] = {box.max.x, box.max.y, box.max.z};
    return zwq_range6(index, min, max, cell_min, cell_max, cell_count);
}

uint32_t zwq_cell_hash(const zwq_index *index, zcell_coord cell)
{
    uint64_t h = (uint64_t)cell.x * UINT64_C(0x9e3779b97f4a7c15);
    h ^= (uint64_t)cell.y * UINT64_C(0xc2b2ae3d27d4eb4f);
    h ^= (uint64_t)cell.z * UINT64_C(0x165667b19e3779f9);
    h ^= h >> 29;
    h *= UINT64_C(0xbf58476d1ce4e5b9);
    h ^= h >> 32;
    return (uint32_t)(h % index->bucket_count);
}

static bool hit_before(struct zwq_hit a, struct zwq_hit b)
{
    return a.distance2 < b.distance2 ||
           (a.distance2 == b.distance2 && a.handle < b.handle);
}

void zwq_hit_offer(struct zwq_hit *out, size_t capacity, size_t *count,
                   struct zwq_hit hit)
{
    size_t at = *count;
    if (at == capacity) {
        if (!hit_before(hit, out[at - 1]))
            return;
        --at;
    }
    while (at && hit_before(hit, out[at - 1])) {
        out[at] = out[at - 1];
        --at;
    }
    out[at] = hit;
    if (*count < capacity)
        ++*count;
}

static bool ray_before(struct zwq_ray_hit a, struct zwq_ray_hit b)
{
    return a.t < b.t || (a.t == b.t && a.handle < b.handle);
}

void zwq_ray_offer(struct zwq_ray_hit *out, size_t capacity, size_t *count,
                   struct zwq_ray_hit hit)
{
    size_t at = *count;
    if (at == capacity) {
        if (!ray_before(hit, out[at - 1]))
            return;
        --at;
    }
    while (at && ray_before(hit, out[at - 1])) {
        out[at] = out[at - 1];
        --at;
    }
    out[at] = hit;
    if (*count < capacity)
        ++*count;
}

uint64_t zwq_begin_query(zwq_index *index)
{
    if (index->visit_epoch == UINT64_MAX) {
        for (uint32_t i = 0; i < index->entity_capacity; ++i)
            index->entities[i].visit_mark = 0;
        index->visit_epoch = 0;
    }
    return ++index->visit_epoch;
}

enum zcontract_err zwq_cell_coord(const zwq_index *index,
                                  struct zcol_vec3 point, zcell_coord *out)
{
    if (!zwq_ready(index) || !zwq_external(index, out, sizeof *out))
        return ZCONTRACT_INVALID_ARG;
    return zwq_coord_point(index, point.x, point.y, point.z, out);
}
