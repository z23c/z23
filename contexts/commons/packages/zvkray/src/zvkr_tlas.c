/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zvkr_internal.h"

/* Grow a non-overlapping expansion using error-free addition. Three binary
 * float factors can exceed the precision of a single long double. */
static unsigned add_term(long double terms[12], unsigned count, long double term)
{
    unsigned used = 0;
    for (unsigned i = 0; i < count; ++i) {
        long double sum = term + terms[i];
        long double hi = sum - term;
        long double remainder = (term - (sum - hi)) + (terms[i] - hi);
        if (remainder != 0.0L)
            terms[used++] = remainder;
        term = sum;
    }
    if (term != 0.0L)
        terms[used++] = term;
    return used;
}

static long double determinant(const float m[12])
{
    long double terms[12], det = 0.0L;
    unsigned count = 0;
    for (unsigned i = 0; i < 3; ++i) {
        unsigned j = (i + 1) % 3, k = (i + 2) % 3;
        long double forward = (long double)m[i] * m[4 + j], reverse = -(long double)m[i] * m[4 + k];
        long double positive = forward * m[8 + k], negative = reverse * m[8 + j];
        count = add_term(terms, count, fmal(forward, m[8 + k], -positive));
        count = add_term(terms, count, positive);
        count = add_term(terms, count, fmal(reverse, m[8 + j], -negative));
        count = add_term(terms, count, negative);
    }
    for (unsigned i = 0; i < count; ++i)
        det += terms[i];
    return det;
}

static bool invert(const float m[12], long double out[12])
{
    long double adj[3][3];
    for (unsigned r = 0; r < 3; ++r) {
        unsigned j = (r + 1) % 3, k = (r + 2) % 3;
        for (unsigned c = 0; c < 3; ++c) {
            unsigned u = (c + 1) % 3, v = (c + 2) % 3;
            adj[c][r] = (long double)m[4 * j + u] * m[4 * k + v] -
                        (long double)m[4 * j + v] * m[4 * k + u];
        }
    }
    long double det = determinant(m);
    if (!isfinite(det) || det == 0.0L)
        return false;
    for (unsigned r = 0; r < 3; ++r) {
        long double translation = 0.0L;
        for (unsigned c = 0; c < 3; ++c) {
            long double x = adj[r][c] / det;
            if (!isfinite(x) || fabsl(x) > DBL_MAX)
                return false;
            out[r * 4 + c] = x;
            translation -= x * m[c * 4 + 3];
        }
        if (!isfinite(translation) || fabsl(translation) > DBL_MAX)
            return false;
        out[r * 4 + 3] = translation;
    }
    return true;
}

static long double corner_row(const float m[4], const double point[3], double *lo, double *hi)
{
    long double terms[12] = {m[3]}, sum = 0.0L;
    unsigned count = 1;
    for (unsigned a = 0; a < 3; ++a)
        count = add_term(terms, count, (long double)m[a] * point[a]);
    for (unsigned i = 0; i < count; ++i)
        sum += terms[i];
    double rounded = (double)sum;
    count = add_term(terms, count, -(long double)rounded);
    long double residual = count ? terms[count - 1] : 0.0L;
    *lo = residual < 0.0L ? nextafter(rounded, -INFINITY) : rounded;
    *hi = residual > 0.0L ? nextafter(rounded, INFINITY) : rounded;
    return sum;
}

static struct zvkr_aabb world_bounds(const float m[12], const struct zvkr_aabb *local,
    long double world_anchor[3])
{
    struct zvkr_aabb world = zvkr_empty_box();
    for (unsigned corner = 0; corner < 8; ++corner) {
        struct zvkr_aabb point;
        double position[3];
        for (unsigned a = 0; a < 3; ++a)
            position[a] = (corner & (1u << a)) ? local->hi[a] : local->lo[a];
        for (unsigned r = 0; r < 3; ++r) {
            long double x = corner_row(m + r * 4, position, &point.lo[r], &point.hi[r]);
            if (corner == 0)
                world_anchor[r] = x;
        }
        zvkr_include(&world, &point);
    }
    return world;
}

static enum zcontract_err validate_instance(const struct zvkr_instance *instance, uint32_t blas_count)
{
    if (instance->blas_index >= blas_count ||
        instance->custom_index > 0xffffffu || instance->sbt_record_offset > 0xffffffu)
        return ZCONTRACT_OUT_OF_RANGE;
    unsigned opacity = ZVKR_FORCE_OPAQUE | ZVKR_FORCE_NON_OPAQUE;
    if ((instance->flags & ~15u) || (instance->flags & opacity) == opacity)
        return ZCONTRACT_INVALID_ARG;
    for (unsigned i = 0; i < 12; ++i)
        if (!isfinite(instance->xform[i]))
            return ZCONTRACT_INVALID_ARG;
    long double inverse[12];
    return invert(instance->xform, inverse) ? ZCONTRACT_OK : ZCONTRACT_INVALID_ARG;
}

static struct zvkr_aabb instance_bounds(const void *data, uint32_t id)
{
    const struct zvkr_instance_cache *cache = data;
    return cache[id].bounds;
}

static enum zcontract_err validate_scene(const struct zvkr_blas *blases, uint32_t blas_count,
    const struct zvkr_range *ranges, size_t count)
{
    for (uint32_t i = 0; i < blas_count; ++i) {
        struct zvkr_range backing[4];
        enum zcontract_err err = zvkr_blas_ranges(&blases[i], backing);
        if (err)
            return err;
        for (unsigned j = 0; j < 4; ++j)
            for (size_t k = 0; k < count; ++k)
                if (!zvkr_disjoint(&backing[j], &ranges[k]))
                    return ZCONTRACT_INVALID_ARG;
    }
    return ZCONTRACT_OK;
}

enum zcontract_err zvkr_tlas_build(struct zvkr_tlas *out,
    const struct zvkr_blas *blases, uint32_t blas_count,
    const struct zvkr_instance *instances, uint32_t instance_count,
    struct zvkr_instance_cache *cache, uint32_t cache_capacity,
    struct zvkr_bvh_node *nodes, uint32_t node_capacity, uint32_t *instance_order,
    uint32_t order_capacity, uint32_t *scratch, uint32_t scratch_capacity)
{
    if (!blas_count || !instance_count)
        return ZCONTRACT_INVALID_ARG;
    if (instance_count > UINT32_MAX / 2 || node_capacity < 2 * instance_count ||
        cache_capacity < instance_count || order_capacity < instance_count ||
        scratch_capacity < instance_count)
        return ZCONTRACT_CAPACITY;

    const struct zvkr_range ranges[] = {
        ZVKR_RANGE(out, 1, struct zvkr_tlas), ZVKR_RANGE(blases, blas_count, struct zvkr_blas),
        ZVKR_RANGE(instances, instance_count, struct zvkr_instance),
        ZVKR_RANGE(cache, cache_capacity, struct zvkr_instance_cache),
        ZVKR_RANGE(nodes, node_capacity, struct zvkr_bvh_node),
        ZVKR_RANGE(instance_order, order_capacity, uint32_t),
        ZVKR_RANGE(scratch, scratch_capacity, uint32_t)
    };
    const size_t count = sizeof ranges / sizeof ranges[0];
    enum zcontract_err err = zvkr_ranges(ranges, count);
    if (err)
        return err;
    err = validate_scene(blases, blas_count, ranges, count);
    if (err)
        return err;
    for (uint32_t i = 0; i < instance_count; ++i) {
        err = validate_instance(&instances[i], blas_count);
        if (err)
            return err;
    }

    uint32_t active = 0;
    for (uint32_t i = 0; i < instance_count; ++i) {
        const struct zvkr_instance *instance = &instances[i];
        (void)invert(instance->xform, cache[i].inverse);
        cache[i].bounds = world_bounds(instance->xform, &blases[instance->blas_index].nodes[0].bounds,
            cache[i].world_anchor);
        if (instance->mask)
            instance_order[active++] = i;
    }
    struct zvkr_tree tree = {.nodes = nodes, .order = instance_order, .scratch = scratch,
        .data = cache, .bounds = instance_bounds};
    zvkr_tree_build(&tree, active);
    *out = (struct zvkr_tlas){
        .instances = instances, .cache = cache, .blases = blases, .nodes = nodes,
        .instance_order = instance_order, .instance_count = instance_count, .blas_count = blas_count,
        .active_count = active, .node_count = tree.node_count, .leaf_count = tree.leaf_count,
        .max_depth = tree.max_depth, .sah_cost = zvkr_tree_cost(nodes, tree.node_count)
    };
    return ZCONTRACT_OK;
}
