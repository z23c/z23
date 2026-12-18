/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

#include <math.h>

struct dda {
    double origin[3], delta[3], size;
    zcell_coord cell;
    int step[3];
    double next[3], advance[3];
};

static bool finite_vec(struct zcol_vec3 v)
{
    return isfinite(v.x) && isfinite(v.y) && isfinite(v.z);
}

static bool outputs_ok(const zwq_index *index, const struct zwq_ray_hit *closest,
                       const struct zwq_ray_hit *hits, size_t capacity,
                       const size_t *count)
{
    if (!zwq_ready(index) || (!closest && !hits))
        return false;
    if (closest && !zwq_external(index, closest, sizeof *closest))
        return false;
    if (!hits)
        return capacity == 0 && count == NULL;
    if (!zwq_output_ok(index, hits, capacity, sizeof *hits, count))
        return false;
    if (closest && !zwq_disjoint(closest, sizeof *closest, count, sizeof *count))
        return false;
    return !closest || zwq_disjoint(closest, sizeof *closest, hits,
                                    capacity * sizeof *hits);
}

static uint64_t axis_steps(int64_t a, int64_t b)
{
    return a < b ? (uint64_t)(b - a) : (uint64_t)(a - b);
}

static enum zcontract_err dda_init(const zwq_index *index, struct zcol_vec3 origin,
                                   struct zcol_vec3 delta, struct dda *dda)
{
    double end[3] = {origin.x + (double)delta.x, origin.y + (double)delta.y,
                     origin.z + (double)delta.z};
    zcell_coord last;
    enum zcontract_err status = zwq_coord_point(index, origin.x, origin.y,
                                                origin.z, &dda->cell);
    if (status != ZCONTRACT_OK)
        return status;
    status = zwq_coord_point(index, end[0], end[1], end[2], &last);
    if (status != ZCONTRACT_OK)
        return status;
    uint64_t steps = 1 + axis_steps(dda->cell.x, last.x) +
                     axis_steps(dda->cell.y, last.y) + axis_steps(dda->cell.z, last.z);
    if (steps > ZWQ_RAY_CELL_LIMIT)
        return ZCONTRACT_OUT_OF_RANGE;
    dda->origin[0] = origin.x;
    dda->origin[1] = origin.y;
    dda->origin[2] = origin.z;
    dda->delta[0] = delta.x;
    dda->delta[1] = delta.y;
    dda->delta[2] = delta.z;
    dda->size = index->cell_size;
    int64_t coords[3] = {dda->cell.x, dda->cell.y, dda->cell.z};
    for (unsigned i = 0; i < 3; ++i) {
        dda->step[i] = dda->delta[i] > 0 ? 1 : dda->delta[i] < 0 ? -1 : 0;
        double boundary = (coords[i] + (dda->step[i] > 0 ? 1 : 0)) * dda->size;
        dda->next[i] = dda->step[i] ? (boundary - dda->origin[i]) / dda->delta[i]
                                    : INFINITY;
        dda->advance[i] = dda->step[i] ? dda->size / fabs(dda->delta[i]) : INFINITY;
    }
    return ZCONTRACT_OK;
}

static double dda_next(struct dda *dda)
{
    unsigned axis = 0;
    if (dda->next[1] < dda->next[axis])
        axis = 1;
    if (dda->next[2] < dda->next[axis])
        axis = 2;
    double at = dda->next[axis];
    int64_t *coord = axis == 0 ? &dda->cell.x : axis == 1 ? &dda->cell.y : &dda->cell.z;
    *coord += dda->step[axis];
    dda->next[axis] += dda->advance[axis];
    return at < 0.0 ? 0.0 : at;
}

static void inside_normal(struct zcol_aabb b, const double origin[3],
                          struct zcol_vec3 *normal)
{
    double best = INFINITY;
    unsigned axis = 0;
    int sign = -1;
    float lo[3] = {b.min.x, b.min.y, b.min.z};
    float hi[3] = {b.max.x, b.max.y, b.max.z};
    for (unsigned i = 0; i < 3; ++i) {
        double dl = origin[i] - lo[i], dh = hi[i] - origin[i];
        if (dl < best) {
            best = dl;
            axis = i;
            sign = -1;
        }
        if (dh < best) {
            best = dh;
            axis = i;
            sign = 1;
        }
    }
    *normal = (struct zcol_vec3){0};
    float *component = axis == 0 ? &normal->x : axis == 1 ? &normal->y : &normal->z;
    *component = (float)sign;
}

static void slab_interval(double lo, double hi, double origin, double delta,
                          double *entry, double *exit)
{
    *entry = ((delta > 0 ? lo : hi) - origin) / delta;
    *exit = ((delta > 0 ? hi : lo) - origin) / delta;
}

static bool slab(struct zcol_aabb b, const double origin[3], const double delta[3],
                 float *t, struct zcol_vec3 *normal)
{
    double lo[3] = {b.min.x, b.min.y, b.min.z};
    double hi[3] = {b.max.x, b.max.y, b.max.z};
    double near = 0.0, far = 1.0;
    for (unsigned i = 0; i < 3; ++i) {
        if (delta[i] == 0.0) {
            if (origin[i] < lo[i] || origin[i] > hi[i])
                return false;
            continue;
        }
        double a, z;
        slab_interval(lo[i], hi[i], origin[i], delta[i], &a, &z);
        if (a > near) {
            near = a;
            *normal = (struct zcol_vec3){0};
            float *component = i == 0 ? &normal->x : i == 1 ? &normal->y : &normal->z;
            *component = delta[i] > 0 ? -1.0f : 1.0f;
        }
        if (z < far)
            far = z;
        if (near > far)
            return false;
    }
    if (near == 0.0)
        inside_normal(b, origin, normal);
    *t = (float)near;
    return true;
}

static bool ray_box(struct zcol_vec3 origin, struct zcol_vec3 delta,
                    struct zcol_aabb box, struct zwq_ray_hit *hit)
{
    if (zwq_strict_box(box)) {
        struct zcol_sweep sweep;
        struct zcol_sphere point = {.center = origin, .radius = 0.0f};
        if (!zcol_sweep_sphere_aabb(point, delta, box, &sweep))
            return false;
        hit->t = sweep.toi;
        hit->hit_point = sweep.point;
        hit->hit_normal = sweep.normal;
        return true;
    }
    double o[3] = {origin.x, origin.y, origin.z};
    double d[3] = {delta.x, delta.y, delta.z};
    if (!slab(box, o, d, &hit->t, &hit->hit_normal))
        return false;
    hit->hit_point = (struct zcol_vec3){
        (float)(o[0] + d[0] * hit->t), (float)(o[1] + d[1] * hit->t),
        (float)(o[2] + d[2] * hit->t)
    };
    return true;
}

static bool before(struct zwq_ray_hit a, struct zwq_ray_hit b)
{
    return a.t < b.t || (a.t == b.t && a.handle < b.handle);
}

static void scan(zwq_index *index, zcell_coord cell, uint64_t epoch,
                 struct zcol_vec3 origin, struct zcol_vec3 delta,
                 struct zwq_filter filter, struct zwq_ray_hit *hits,
                 size_t capacity, size_t *count, struct zwq_ray_hit *best)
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
        struct zwq_ray_hit hit = {.handle = e->handle, .tag = e->tag};
        if (!ray_box(origin, delta, e->bounds, &hit))
            continue;
        if (hits)
            zwq_ray_offer(hits, capacity, count, hit);
        if (!best->handle || before(hit, *best))
            *best = hit;
    }
}

static struct zwq_ray_hit traverse(zwq_index *index, struct dda *dda,
                                   struct zcol_vec3 origin, struct zcol_vec3 delta,
                                   struct zwq_filter filter, struct zwq_ray_hit *hits,
                                   size_t capacity, size_t *count)
{
    struct zwq_ray_hit best = {0};
    uint64_t epoch = zwq_begin_query(index);
    double entry = 0.0;
    for (;;) {
        if (best.handle && !hits && entry > best.t)
            break;
        scan(index, dda->cell, epoch, origin, delta, filter, hits,
             capacity, count, &best);
        double next = dda_next(dda);
        if (next > 1.0)
            break;
        entry = next;
    }
    return best;
}

enum zcontract_err zwq_raycast(zwq_index *index, struct zcol_vec3 origin,
                               struct zcol_vec3 delta, struct zwq_filter filter,
                               struct zwq_ray_hit *closest,
                               struct zwq_ray_hit *hits, size_t hit_capacity,
                               size_t *hit_count)
{
    if (!outputs_ok(index, closest, hits, hit_capacity, hit_count) ||
        !finite_vec(origin) || !finite_vec(delta) ||
        (delta.x == 0 && delta.y == 0 && delta.z == 0))
        return ZCONTRACT_INVALID_ARG;
    struct dda dda;
    enum zcontract_err status = dda_init(index, origin, delta, &dda);
    if (status != ZCONTRACT_OK)
        return status;
    size_t count = 0;
    struct zwq_ray_hit best = traverse(index, &dda, origin, delta, filter,
                                      hits, hit_capacity, &count);
    if (closest)
        *closest = best;
    if (hits)
        *hit_count = count;
    return ZCONTRACT_OK;
}
