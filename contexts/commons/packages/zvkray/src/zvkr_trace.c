/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zvkr_internal.h"

struct trace_ray {
    long double origin[3], dir[3], anchor[3], t_min;
};

struct trace_state {
    struct zvkr_hit hit;
    long double limit, start;
    int dir_exponent;
    bool any;
};

struct projection {
    unsigned x, y, z;
    long double sx, sy;
};

static bool slab_hit(const struct zvkr_aabb *box, const struct trace_ray *ray, long double hi)
{
    long double lo = ray->t_min;
    for (unsigned a = 0; a < 3; ++a) {
        long double origin = ray->origin[a], dir = ray->dir[a];
        long double lower = box->lo[a] - ray->anchor[a], upper = box->hi[a] - ray->anchor[a];
        if (dir == 0.0L) {
            if (origin < lower || origin > upper)
                return false;
            continue;
        }
        long double enter = (lower - origin) / dir;
        long double exit = (upper - origin) / dir;
        if (enter > exit) {
            long double swap = enter;
            enter = exit;
            exit = swap;
        }
        enter = nextafterl(enter, -INFINITY);
        exit = nextafterl(exit, INFINITY);
        if (enter > lo)
            lo = enter;
        if (exit < hi)
            hi = exit;
        if (lo > hi)
            return false;
    }
    return true;
}

static struct projection project_along(const struct trace_ray *ray)
{
    unsigned z = 0;
    for (unsigned a = 1; a < 3; ++a)
        if (fabsl(ray->dir[a]) > fabsl(ray->dir[z]))
            z = a;
    unsigned x = (z + 1) % 3, y = (z + 2) % 3;
    return (struct projection){x, y, z, ray->dir[x] / ray->dir[z], ray->dir[y] / ray->dir[z]};
}

static void project_vertex(const float *v, const struct trace_ray *ray,
    const struct projection *p, long double out[3])
{
    long double z = ((long double)v[p->z] - ray->anchor[p->z]) - ray->origin[p->z];
    out[0] = (((long double)v[p->x] - ray->anchor[p->x]) - ray->origin[p->x]) - p->sx * z;
    out[1] = (((long double)v[p->y] - ray->anchor[p->y]) - ray->origin[p->y]) - p->sy * z;
    out[2] = z;
}

static long double edge(const long double a[3], const long double b[3])
{
    /* Round both products before subtraction so reversing an edge
     * always reverses its sign, even with contraction enabled. */
    volatile long double ab = a[0] * b[1], ba = a[1] * b[0];
    return ab - ba;
}

static bool facing_culled(long double det, long double axis_dir, uint8_t cull, uint8_t flags)
{
    if (flags & ZVKR_CULL_DISABLE)
        return false;
    bool front = (det < 0.0L) == (axis_dir > 0.0L);
    if (flags & ZVKR_FLIP_FACING)
        front = !front;
    return (cull & (front ? ZVKR_CULL_FRONT : ZVKR_CULL_BACK)) != 0;
}

static bool intersection(const long double v[3][3], const struct trace_ray *ray,
    const struct projection *p, const struct trace_state *state, uint8_t cull, uint8_t flags,
    long double tuv[3])
{
    /* Solve the ray/triangle barycentric system in sheared ray coordinates.
     * The shared-edge numerators are evaluated independently of winding. */
    long double w = edge(v[1], v[2]), u = edge(v[2], v[0]), b = edge(v[0], v[1]);
    if ((w < 0.0L || u < 0.0L || b < 0.0L) && (w > 0.0L || u > 0.0L || b > 0.0L))
        return false;
    long double det = (w + u) + b;
    if (!isfinite(det) || det == 0.0L || facing_culled(det, ray->dir[p->z], cull, flags))
        return false;
    tuv[1] = u / det;
    tuv[2] = b / det;
    /* Anchor at vertex zero to preserve the exact interval endpoint for
     * triangles perpendicular to the dominant axis. */
    long double z = v[0][2] + tuv[1] * (v[1][2] - v[0][2]) + tuv[2] * (v[2][2] - v[0][2]);
    tuv[0] = z / ray->dir[p->z];
    return isfinite(tuv[0]) && ray->t_min <= tuv[0] && tuv[0] <= state->limit;
}

static bool wins_tie(const struct zvkr_hit *hit, uint32_t instance, uint32_t id)
{
    return instance < hit->instance_index ||
        (instance == hit->instance_index && id < hit->primitive_index);
}

static bool triangle(const struct zvkr_blas *blas, uint32_t id, uint32_t instance,
    const struct trace_ray *ray, const struct projection *p, uint8_t cull, uint8_t flags,
    struct trace_state *state)
{
    long double v[3][3], tuv[3];
    for (unsigned i = 0; i < 3; ++i) {
        uint32_t vertex = blas->indices[(size_t)id * 3 + i];
        project_vertex(blas->xyz + (size_t)vertex * 3, ray, p, v[i]);
    }
    if (!intersection(v, ray, p, state, cull, flags, tuv))
        return false;
    if (state->hit.hit && tuv[0] == state->limit && !wins_tie(&state->hit, instance, id))
        return false;
    long double t = state->start + scalbnl(tuv[0], -state->dir_exponent);
    if (!isfinite(t) || fabsl(t) > DBL_MAX)
        return false;
    state->limit = tuv[0];
    state->hit = (struct zvkr_hit){.t = (double)t, .u = (double)tuv[1], .v = (double)tuv[2],
        .instance_index = instance, .primitive_index = id, .hit = true};
    return state->any;
}

static struct trace_ray object_ray(const struct trace_ray *world,
    const struct zvkr_instance_cache *cache, const double anchor[3])
{
    struct trace_ray local = {.t_min = world->t_min};
    for (unsigned r = 0; r < 3; ++r) {
        local.anchor[r] = anchor[r];
        for (unsigned a = 0; a < 3; ++a) {
            long double relative = world->origin[a] - cache->world_anchor[a];
            local.origin[r] += cache->inverse[r * 4 + a] * relative;
            local.dir[r] += cache->inverse[r * 4 + a] * world->dir[a];
        }
    }
    return local;
}

static bool nonzero_dir(const struct trace_ray *ray)
{
    return ray->dir[0] != 0.0L || ray->dir[1] != 0.0L || ray->dir[2] != 0.0L;
}

static bool trace_instance(const struct zvkr_tlas *tlas, uint32_t id,
    const struct zvkr_ray *ray, const struct trace_ray *world, struct trace_state *state)
{
    const struct zvkr_instance *instance = &tlas->instances[id];
    if (!(instance->mask & ray->cull_mask))
        return false;
    const struct zvkr_instance_cache *cache = &tlas->cache[id];
    if (!slab_hit(&cache->bounds, world, state->limit))
        return false;
    const struct zvkr_blas *blas = &tlas->blases[instance->blas_index];
    struct trace_ray local = object_ray(world, cache, blas->nodes[0].bounds.lo);
    if (!nonzero_dir(&local))
        return false;
    struct projection p = project_along(&local);
    for (uint32_t n = 0; n < blas->node_count;) {
        const struct zvkr_bvh_node *node = &blas->nodes[n];
        if (!slab_hit(&node->bounds, &local, state->limit)) {
            n = node->escape;
            continue;
        }
        for (uint32_t i = 0; i < node->count; ++i) {
            uint32_t primitive = blas->prim_order[node->start + i];
            if (triangle(blas, primitive, id, &local, &p, ray->flags, instance->flags, state))
                return true;
        }
        ++n;
    }
    return false;
}

static bool shift_ray(const struct zvkr_ray *ray, struct trace_ray *world,
    struct trace_state *state)
{
    long double largest = 0.0L;
    for (unsigned a = 0; a < 3; ++a)
        if (fabsl(ray->dir[a]) > largest)
            largest = fabsl(ray->dir[a]);
    (void)frexpl(largest, &state->dir_exponent);
    /* Rebase the interval at its lower endpoint before applying the inverse.
     * Use a power of two to keep very large direction components in range. */
    for (unsigned a = 0; a < 3; ++a) {
        world->origin[a] = fmal(state->start, ray->dir[a], ray->origin[a]);
        if (!isfinite(world->origin[a]))
            return false;
        world->dir[a] = scalbnl(ray->dir[a], -state->dir_exponent);
    }
    world->t_min = scalbnl((long double)ray->t_min - state->start, state->dir_exponent);
    state->limit = scalbnl((long double)ray->t_max - state->start, state->dir_exponent);
    return true;
}

static struct zvkr_hit trace(const struct zvkr_tlas *tlas, const struct zvkr_ray *ray, bool any)
{
    struct trace_ray world = {0};
    struct trace_state state = {.start = ray->t_min, .any = any};
    if (!shift_ray(ray, &world, &state)) {
        state.start = 0.0L;
        (void)shift_ray(ray, &world, &state);
    }
    for (uint32_t n = 0; n < tlas->node_count;) {
        const struct zvkr_bvh_node *node = &tlas->nodes[n];
        if (!slab_hit(&node->bounds, &world, state.limit)) {
            n = node->escape;
            continue;
        }
        for (uint32_t i = 0; i < node->count; ++i) {
            uint32_t id = tlas->instance_order[node->start + i];
            if (trace_instance(tlas, id, ray, &world, &state))
                return state.hit;
        }
        ++n;
    }
    return state.hit;
}

static enum zcontract_err trace_backing(const struct zvkr_tlas *tlas,
    const struct zvkr_range *ray, const struct zvkr_range *out)
{
    for (uint32_t i = 0; i < tlas->blas_count; ++i) {
        struct zvkr_range backing[4];
        enum zcontract_err err = zvkr_blas_ranges(&tlas->blases[i], backing);
        if (err)
            return err;
        for (unsigned j = 0; j < 4; ++j)
            if (!zvkr_disjoint(ray, &backing[j]) || !zvkr_disjoint(out, &backing[j]))
                return ZCONTRACT_INVALID_ARG;
    }
    return ZCONTRACT_OK;
}

static enum zcontract_err trace_args(const struct zvkr_tlas *tlas,
    const struct zvkr_ray *ray, const struct zvkr_range out)
{
    const struct zvkr_range inputs[] = {
        ZVKR_RANGE(tlas, 1, struct zvkr_tlas), ZVKR_RANGE(ray, 1, struct zvkr_ray), out
    };
    enum zcontract_err err = zvkr_ranges(inputs, sizeof inputs / sizeof inputs[0]);
    if (err)
        return err;
    if (!tlas->blas_count || !tlas->instance_count ||
        !isfinite(ray->t_min) || isnan(ray->t_max) || ray->t_min > ray->t_max || (ray->flags & ~3u))
        return ZCONTRACT_INVALID_ARG;
    struct trace_ray world = {0};
    for (unsigned a = 0; a < 3; ++a) {
        if (!isfinite(ray->origin[a]) || !isfinite(ray->dir[a]))
            return ZCONTRACT_INVALID_ARG;
        world.dir[a] = ray->dir[a];
    }
    if (!nonzero_dir(&world))
        return ZCONTRACT_INVALID_ARG;

    const struct zvkr_range ranges[] = {
        inputs[0], inputs[1], inputs[2], ZVKR_RANGE(tlas->blases, tlas->blas_count, struct zvkr_blas),
        ZVKR_RANGE(tlas->instances, tlas->instance_count, struct zvkr_instance),
        ZVKR_RANGE(tlas->cache, tlas->instance_count, struct zvkr_instance_cache),
        ZVKR_RANGE(tlas->nodes, tlas->node_count, struct zvkr_bvh_node),
        ZVKR_RANGE(tlas->instance_order, tlas->active_count, uint32_t)
    };
    err = zvkr_ranges(ranges, sizeof ranges / sizeof ranges[0]);
    return err ? err : trace_backing(tlas, &inputs[1], &out);
}

enum zcontract_err zvkr_trace_closest(const struct zvkr_tlas *tlas,
    const struct zvkr_ray *ray, struct zvkr_hit *out)
{
    enum zcontract_err err = trace_args(tlas, ray, (struct zvkr_range)ZVKR_RANGE(out, 1, struct zvkr_hit));
    if (!err)
        *out = trace(tlas, ray, false);
    return err;
}

enum zcontract_err zvkr_trace_any_hit(const struct zvkr_tlas *tlas,
    const struct zvkr_ray *ray, bool *out)
{
    enum zcontract_err err = trace_args(tlas, ray, (struct zvkr_range)ZVKR_RANGE(out, 1, bool));
    if (!err)
        *out = trace(tlas, ray, true).hit;
    return err;
}
