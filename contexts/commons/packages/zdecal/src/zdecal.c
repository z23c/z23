/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zdecal/zdecal.h"

#include <float.h>
#include <math.h>
#include <stddef.h>

struct point { double c[3]; };

static struct point widen(struct zdc_vec3 v)
{
    return (struct point){{v.x, v.y, v.z}};
}

static bool fits_vec(struct point p)
{
    for (int i = 0; i < 3; ++i)
        if (!(fabs(p.c[i]) <= FLT_MAX))
            return false;
    return true;
}

static struct point subtract(struct point a, struct point b)
{
    for (int i = 0; i < 3; ++i)
        a.c[i] -= b.c[i];
    return a;
}

static double dot(struct point a, struct point b)
{
    return a.c[0]*b.c[0] + a.c[1]*b.c[1] + a.c[2]*b.c[2];
}

static struct point cross(struct point a, struct point b)
{
    return (struct point){{a.c[1]*b.c[2] - a.c[2]*b.c[1],
                           a.c[2]*b.c[0] - a.c[0]*b.c[2],
                           a.c[0]*b.c[1] - a.c[1]*b.c[0]}};
}

static bool projector_ok(const struct zdc_projector *p)
{
    if (!p || !fits_vec(widen(p->center)) || !isfinite(p->normal_bias) ||
        !(p->min_normal_dot >= 0 && p->min_normal_dot <= 1))
        return false;

    const struct zdc_vec3 axes[] = {p->right, p->up, p->forward};
    for (int i = 0; i < 3; ++i) {
        if (!fits_vec(widen(axes[i])) || !isfinite(p->half_extents[i]) || p->half_extents[i] <= 0)
            return false;
        for (int j = 0; j <= i; ++j) {
            double d = dot(widen(axes[i]), widen(axes[j]));
            if (fabs(d - (i == j)) > 1e-5)
                return false;
        }
    }
    return true;
}

/* A convex triangle gains at most one vertex per cutting plane. */
struct polygon {
    struct point v[9];
    unsigned n;
};

static struct point intersection(struct point a, struct point b, int axis, double bound)
{
    double t = (bound - a.c[axis]) / (b.c[axis] - a.c[axis]);
    for (int i = 0; i < 3; ++i)
        a.c[i] += t * (b.c[i] - a.c[i]);
    a.c[axis] = bound;
    return a;
}

static bool clip_plane(struct polygon *poly, int axis, double bound)
{
    struct polygon next = {};
    struct point a = poly->v[poly->n - 1];
    for (unsigned i = 0; i < poly->n; ++i) {
        struct point b = poly->v[i];
        double da = bound - a.c[axis], db = bound - b.c[axis];
        /* On-plane endpoints are emitted once by the inclusion test. */
        if ((da < 0 && db > 0) || (da > 0 && db < 0)) {
            if (next.n == 9)
                return false;
            next.v[next.n++] = intersection(a, b, axis, bound);
        }
        if (bound > 0 ? db >= 0 : db <= 0) {
            if (next.n == 9)
                return false;
            next.v[next.n++] = b;
        }
        a = b;
    }
    *poly = next;
    return true;
}

static struct point local_point(const struct zdc_projector *p, struct point world)
{
    struct point d = subtract(world, widen(p->center));
    return (struct point){{dot(d, widen(p->right)), dot(d, widen(p->up)),
                           dot(d, widen(p->forward))}};
}

static float uv(double x, double extent)
{
    return (float)fmin(1, fmax(0, 0.5 + 0.5 * (x / extent)));
}

static bool vertex(const struct zdc_projector *p, struct point q, struct point n,
                   struct zdc_vert *out)
{
    struct point pos = widen(p->center);
    const struct point axes[] = {widen(p->right), widen(p->up), widen(p->forward)};
    for (int i = 0; i < 3; ++i) {
        for (int j = 0; j < 3; ++j)
            pos.c[i] += q.c[j] * axes[j].c[i];
        pos.c[i] += n.c[i] * p->normal_bias;
    }
    if (!fits_vec(pos))
        return false;
    *out = (struct zdc_vert){{pos.c[0], pos.c[1], pos.c[2]},
                             {n.c[0], n.c[1], n.c[2]},
                             uv(q.c[0], p->half_extents[0]),
                             uv(q.c[1], p->half_extents[1])};
    return true;
}

struct mesh {
    struct zdc_vert *verts;
    uint32_t cap, count;
};

static bool emit(const struct zdc_projector *p, const struct polygon *poly,
                 struct point n, struct mesh *mesh)
{
    for (unsigned i = 2; i < poly->n; ++i) {
        struct point fan[] = {poly->v[0], poly->v[i-1], poly->v[i]};
        struct point area = cross(subtract(fan[1], fan[0]), subtract(fan[2], fan[0]));
        if (dot(area, area) == 0)
            continue;
        if (mesh->cap - mesh->count < 3)
            return false;
        for (int j = 0; j < 3; ++j)
            if (!vertex(p, fan[j], n, &mesh->verts[mesh->count++]))
                return false;
    }
    return true;
}

static bool project_triangle(const struct zdc_projector *p, const struct zdc_tri *tri,
                             struct mesh *mesh)
{
    struct point w[3];
    for (int i = 0; i < 3; ++i) {
        w[i] = widen(tri->v[i]);
        if (!fits_vec(w[i]))
            return false;
    }
    struct point n = cross(subtract(w[1], w[0]), subtract(w[2], w[0]));
    double length = sqrt(dot(n, n));
    if (length == 0)
        return true;
    for (int i = 0; i < 3; ++i)
        n.c[i] /= length;
    if (-dot(n, widen(p->forward)) < p->min_normal_dot)
        return true;

    struct polygon poly = {.n = 3};
    for (int i = 0; i < 3; ++i)
        poly.v[i] = local_point(p, w[i]);
    for (int i = 0; i < 3; ++i) {
        for (int side = -1; side <= 1; side += 2) {
            if (!clip_plane(&poly, i, side * p->half_extents[i]))
                return false;
            if (poly.n < 3)
                return true;
        }
    }
    return emit(p, &poly, n, mesh);
}

bool zdc_project_mesh(const struct zdc_projector *proj, const struct zdc_tri *tris,
                      uint32_t tri_count, struct zdc_vert *out_verts,
                      uint32_t vert_cap, uint32_t *out_vert_count)
{
    struct mesh mesh = {out_verts, vert_cap, 0};
    bool ok = out_vert_count && out_verts && vert_cap && (tris || !tri_count) &&
              projector_ok(proj);
    for (uint32_t i = 0; ok && i < tri_count; ++i)
        ok = project_triangle(proj, &tris[i], &mesh);
    if (!ok && out_verts)
        for (uint32_t i = 0; i < vert_cap; ++i)
            out_verts[i] = (struct zdc_vert){};
    if (out_vert_count)
        *out_vert_count = ok ? mesh.count : 0;
    return ok;
}

bool zdc_pool_init(struct zdc_pool *pool, struct zdc_instance *items, uint32_t cap)
{
    if (!pool)
        return false;
    *pool = (struct zdc_pool){};
    if (!items || !cap)
        return false;
    for (uint32_t i = 0; i < cap; ++i)
        items[i] = (struct zdc_instance){};
    *pool = (struct zdc_pool){items, cap, 0, 1};
    return true;
}

static bool pool_ok(const struct zdc_pool *pool)
{
    return pool && pool->items && pool->next_slot < pool->cap && pool->next_id;
}

static bool timing_ok(float lifetime, float fade)
{
    return isfinite(lifetime) && lifetime > 0 && fade >= 0 && fade <= lifetime;
}

bool zdc_pool_spawn(struct zdc_pool *pool, uint32_t material_id,
                    const struct zdc_projector *proj, float lifetime_s,
                    float fade_s, uint32_t *out_id)
{
    if (!out_id)
        return false;
    *out_id = 0;
    if (!pool_ok(pool) || !projector_ok(proj) || !timing_ok(lifetime_s, fade_s))
        return false;
    pool->items[pool->next_slot] = (struct zdc_instance){
        pool->next_id, material_id, *proj, 0, lifetime_s, fade_s, true
    };
    *out_id = pool->next_id;
    if (++pool->next_id == 0)
        pool->next_id = 1;
    pool->next_slot = (pool->next_slot + 1) % pool->cap;
    return true;
}

static bool clock_ok(const struct zdc_instance *inst)
{
    return timing_ok(inst->lifetime_s, inst->fade_s) &&
           isfinite(inst->age_s) && inst->age_s >= 0;
}

bool zdc_pool_step(struct zdc_pool *pool, float dt_s, uint32_t *out_active_count)
{
    if (!out_active_count)
        return false;
    *out_active_count = 0;
    if (!pool_ok(pool) || !isfinite(dt_s) || dt_s < 0)
        return false;
    for (uint32_t i = 0; i < pool->cap; ++i)
        if (pool->items[i].active && !clock_ok(&pool->items[i]))
            return false;
    for (uint32_t i = 0; i < pool->cap; ++i) {
        struct zdc_instance *inst = &pool->items[i];
        if (!inst->active)
            continue;
        inst->age_s = (float)fmin(inst->lifetime_s, (double)inst->age_s + dt_s);
        inst->active = inst->age_s < inst->lifetime_s;
        *out_active_count += inst->active;
    }
    return true;
}

float zdc_instance_opacity(const struct zdc_instance *inst)
{
    if (!inst || !inst->active || !clock_ok(inst) || inst->age_s >= inst->lifetime_s)
        return 0;
    float remaining = inst->lifetime_s - inst->age_s;
    return remaining >= inst->fade_s ? 1 : remaining / inst->fade_s;
}
