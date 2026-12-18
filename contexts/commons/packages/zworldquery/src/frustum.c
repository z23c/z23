/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

#include <float.h>
#include <math.h>

struct frustum_bounds {
    double min[3], max[3];
};

struct vertex {
    long double point[3], error[3];
};

static bool plane_valid(struct zwq_plane p)
{
    double n2 = (double)p.normal.x * p.normal.x +
                (double)p.normal.y * p.normal.y +
                (double)p.normal.z * p.normal.z;
    return isfinite(p.normal.x) && isfinite(p.normal.y) &&
           isfinite(p.normal.z) && isfinite(p.offset) && n2 > 0.0;
}

static long double value_at(struct zwq_plane p, long double x, long double y, long double z)
{
    return p.normal.x * x + p.normal.y * y + p.normal.z * z + p.offset;
}

static long double residual_tolerance(struct zwq_plane p, const long double v[3])
{
    return 32 * LDBL_EPSILON * (fabsl(p.normal.x * v[0]) +
           fabsl(p.normal.y * v[1]) + fabsl(p.normal.z * v[2]) + fabsl(p.offset));
}

static bool inside_all(const struct zwq_frustum *f, const long double v[3], bool strict)
{
    for (unsigned i = 0; i < 6; ++i) {
        struct zwq_plane p = f->planes[i];
        long double value = value_at(p, v[0], v[1], v[2]);
        long double tolerance = residual_tolerance(p, v);
        if (strict ? value <= tolerance : value < -tolerance)
            return false;
    }
    return true;
}

static void cross3(const long double a[3], const long double b[3], long double out[3])
{
    out[0] = a[1] * b[2] - a[2] * b[1];
    out[1] = a[2] * b[0] - a[0] * b[2];
    out[2] = a[0] * b[1] - a[1] * b[0];
}

/* With two independent normals, any nontrivial recession cone has a
 * direction on two of its bounding planes, including its lineality case. */
static bool recession_direction(const struct zwq_frustum *f, const long double d[3],
                                unsigned a, unsigned b)
{
    bool forward = true, backward = true;
    for (unsigned i = 0; i < 6; ++i) {
        if (i == a || i == b)
            continue;
        struct zwq_plane p = f->planes[i];
        p.offset = 0;
        long double value = value_at(p, d[0], d[1], d[2]);
        long double tolerance = residual_tolerance(p, d);
        forward = forward && value >= -tolerance;
        backward = backward && value <= tolerance;
    }
    return forward || backward;
}

static bool positively_spans(const struct zwq_frustum *f)
{
    bool independent_pair = false;
    for (unsigned i = 0; i < 6; ++i) {
        struct zcol_vec3 a = f->planes[i].normal;
        for (unsigned j = i + 1; j < 6; ++j) {
            struct zcol_vec3 b = f->planes[j].normal;
            long double d[3];
            cross3((long double[3]){a.x, a.y, a.z}, (long double[3]){b.x, b.y, b.z}, d);
            if (d[0] == 0 && d[1] == 0 && d[2] == 0)
                continue;
            independent_pair = true;
            if (recession_direction(f, d, i, j))
                return false;
        }
    }
    return independent_pair;
}

static void cross_scale(const long double a[3], const long double b[3],
                        long double scale[3])
{
    scale[0] = fabsl(a[1] * b[2]) + fabsl(a[2] * b[1]);
    scale[1] = fabsl(a[2] * b[0]) + fabsl(a[0] * b[2]);
    scale[2] = fabsl(a[0] * b[1]) + fabsl(a[1] * b[0]);
}

static bool intersection(struct zwq_plane a, struct zwq_plane b,
                         struct zwq_plane c, struct vertex *out)
{
    long double av[3] = {a.normal.x, a.normal.y, a.normal.z};
    long double bv[3] = {b.normal.x, b.normal.y, b.normal.z};
    long double cv[3] = {c.normal.x, c.normal.y, c.normal.z};
    long double bc[3], ca[3], ab[3], bc_scale[3], ca_scale[3], ab_scale[3];
    cross3(bv, cv, bc);
    cross3(cv, av, ca);
    cross3(av, bv, ab);
    long double det = av[0] * bc[0] + av[1] * bc[1] + av[2] * bc[2];
    if (det == 0)
        return false;
    cross_scale(bv, cv, bc_scale);
    cross_scale(cv, av, ca_scale);
    cross_scale(av, bv, ab_scale);
    long double det_scale = fabsl(av[0]) * bc_scale[0] +
                            fabsl(av[1]) * bc_scale[1] + fabsl(av[2]) * bc_scale[2];
    for (unsigned i = 0; i < 3; ++i) {
        long double point = (-a.offset * bc[i] - b.offset * ca[i] - c.offset * ab[i]) / det;
        long double numerator_scale = fabsl(a.offset) * bc_scale[i] +
                                      fabsl(b.offset) * ca_scale[i] + fabsl(c.offset) * ab_scale[i];
        out->point[i] = point;
        out->error[i] = 32 * LDBL_EPSILON * (numerator_scale + fabsl(point) * det_scale) /
                        fabsl(det);
        if (!isfinite(point) || !isfinite(out->error[i]))
            return false;
    }
    return true;
}

/* Round the padded bounds outward when narrowing to the grid's double
 * coordinates, so a vertex on a cell boundary survives both query stages. */
static void extend_bounds(struct frustum_bounds *bounds, struct vertex v)
{
    for (unsigned i = 0; i < 3; ++i) {
        long double lo = v.point[i] - v.error[i], hi = v.point[i] + v.error[i];
        double min = (double)lo, max = (double)hi;
        if (min > lo)
            min = nextafter(min, -INFINITY);
        if (max < hi)
            max = nextafter(max, INFINITY);
        bounds->min[i] = fmin(bounds->min[i], min);
        bounds->max[i] = fmax(bounds->max[i], max);
    }
}

static bool frustum_bounds(const struct zwq_frustum *f, struct frustum_bounds *bounds)
{
    if (!positively_spans(f))
        return false;
    unsigned vertices = 0;
    long double center[3] = {0};
    *bounds = (struct frustum_bounds){
        .min = {INFINITY, INFINITY, INFINITY}, .max = {-INFINITY, -INFINITY, -INFINITY}
    };
    for (unsigned i = 0; i < 6; ++i) {
        for (unsigned j = i + 1; j < 6; ++j) {
            for (unsigned k = j + 1; k < 6; ++k) {
                struct vertex v;
                if (!intersection(f->planes[i], f->planes[j], f->planes[k], &v) ||
                    !inside_all(f, v.point, false))
                    continue;
                extend_bounds(bounds, v);
                for (unsigned axis = 0; axis < 3; ++axis)
                    center[axis] += v.point[axis];
                ++vertices;
            }
        }
    }
    if (vertices < 4)
        return false;
    for (unsigned axis = 0; axis < 3; ++axis)
        center[axis] /= vertices;
    /* A strictly feasible point establishes positive volume even when
     * redundant planes enumerate the same vertex more than once. */
    return inside_all(f, center, true);
}

static bool overlaps_bounds(const struct frustum_bounds *bounds, struct zcol_aabb b)
{
    return b.max.x >= bounds->min[0] && b.min.x <= bounds->max[0] &&
           b.max.y >= bounds->min[1] && b.min.y <= bounds->max[1] &&
           b.max.z >= bounds->min[2] && b.min.z <= bounds->max[2];
}

static bool visible(const struct zwq_frustum *f, struct zcol_aabb b)
{
    for (unsigned i = 0; i < 6; ++i) {
        struct zwq_plane p = f->planes[i];
        long double support[3] = {
            p.normal.x >= 0 ? b.max.x : b.min.x,
            p.normal.y >= 0 ? b.max.y : b.min.y,
            p.normal.z >= 0 ? b.max.z : b.min.z
        };
        if (value_at(p, support[0], support[1], support[2]) < -residual_tolerance(p, support))
            return false;
    }
    return true;
}

static void scan(zwq_index *index, zcell_coord cell, uint64_t epoch,
                 const struct zwq_frustum *f, const struct frustum_bounds *bounds,
                 struct zwq_filter filter,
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
        if (!zwq_matches(e, filter) || !overlaps_bounds(bounds, e->bounds) ||
            !visible(f, e->bounds))
            continue;
        struct zwq_hit hit = {
            .handle = e->handle,
            .distance2 = zwq_distance2(e->bounds, f->origin.x, f->origin.y, f->origin.z),
            .tag = e->tag
        };
        zwq_hit_offer(out, capacity, count, hit);
    }
}

enum zcontract_err zwq_query_frustum(zwq_index *index,
                                     struct zwq_frustum frustum,
                                     struct zwq_filter filter,
                                     struct zwq_hit *out, size_t capacity,
                                     size_t *out_count)
{
    if (!zwq_output_ok(index, out, capacity, sizeof *out, out_count))
        return ZCONTRACT_INVALID_ARG;
    if (!isfinite(frustum.origin.x) || !isfinite(frustum.origin.y) ||
        !isfinite(frustum.origin.z))
        return ZCONTRACT_INVALID_ARG;
    for (unsigned i = 0; i < 6; ++i)
        if (!plane_valid(frustum.planes[i]))
            return ZCONTRACT_INVALID_ARG;
    struct frustum_bounds bounds;
    if (!frustum_bounds(&frustum, &bounds))
        return ZCONTRACT_INVALID_ARG;
    zcell_coord lo, hi;
    uint64_t cells;
    enum zcontract_err status = zwq_range6(index, bounds.min, bounds.max, &lo, &hi, &cells);
    if (status != ZCONTRACT_OK)
        return status;
    if (cells > ZWQ_QUERY_CELL_LIMIT)
        return ZCONTRACT_OUT_OF_RANGE;
    uint64_t epoch = zwq_begin_query(index);
    size_t count = 0;
    for (int64_t x = lo.x; x <= hi.x; ++x)
        for (int64_t y = lo.y; y <= hi.y; ++y)
            for (int64_t z = lo.z; z <= hi.z; ++z)
                scan(index, (zcell_coord){x, y, z}, epoch, &frustum, &bounds, filter,
                     out, capacity, &count);
    *out_count = count;
    return ZCONTRACT_OK;
}
