/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zcloth_internal.h"

static bool valid_tet(const struct zcl_tet_constraint *t, uint32_t n)
{
    for (unsigned i = 0; i < 4; ++i) {
        if (t->v[i] >= n)
            return false;
        for (unsigned j = 0; j < i; ++j)
            if (t->v[i] == t->v[j])
                return false;
    }
    return isfinite(t->rest_vol) && nonnegative(t->compliance);
}

static bool topology(const Cloth *c)
{
    if ((c->constraint_count && !c->constraints) || (c->tet_count && !c->tets) ||
        !fits(c->constraint_count, sizeof(*c->constraints)) ||
        !fits(c->tet_count, sizeof(*c->tets)))
        return false;
    for (uint32_t i = 0; i < c->constraint_count; ++i) {
        const struct zcl_dist_constraint *d = &c->constraints[i];
        if (d->a >= c->vert_count || d->b >= c->vert_count || d->a == d->b ||
            !nonnegative(d->rest_len) || !nonnegative(d->compliance))
            return false;
    }
    for (uint32_t i = 0; i < c->tet_count; ++i)
        if (!valid_tet(&c->tets[i], c->vert_count))
            return false;
    return true;
}

bool zcl__cloth_valid(const Cloth *c)
{
    if (!buffers(c) || !nonnegative(c->damping) || c->damping > 1 || !topology(c))
        return false;
    for (unsigned i = 0; i < 3; ++i)
        if (!isfinite(c->wind[i]) || !isfinite(c->gravity[i]))
            return false;
    for (uint32_t i = 0; i < c->vert_count; ++i)
        if (!finite_vec(c->pos[i]) || !finite_vec(c->vel[i]) ||
            !finite_vec(c->prev_pos[i]) || !nonnegative(c->inv_mass[i]))
            return false;
    return true;
}

static bool valid_shape(const struct zcl_collider *s)
{
    if (!finite_vec(s->a) || !nonnegative(s->friction) || s->friction > 1)
        return false;
    if (s->kind == ZCL_COL_PLANE)
        return finite_vec(s->b) && length(wide(s->b)) > 0;
    return nonnegative(s->radius) && s->radius > 0 &&
        (s->kind == ZCL_COL_SPHERE || (s->kind == ZCL_COL_CAPSULE && finite_vec(s->b)));
}

/* Semi-implicit quadratic particle drag, bounded by relative air speed. */
static bool predict(Cloth *c, double h, bool drag)
{
    D3 air = {c->wind[0], c->wind[1], c->wind[2]};
    D3 g = {c->gravity[0], c->gravity[1], c->gravity[2]};
    for (uint32_t i = 0; i < c->vert_count; ++i) {
        c->prev_pos[i] = c->pos[i];
        if (!c->inv_mass[i])
            continue;
        D3 v = add(wide(c->vel[i]), scale(g, h));
        D3 relative = sub(air, v);
        double k = drag ? 0.1*h*c->inv_mass[i]*length(relative) : 0;
        v = add(v, scale(relative, k/(1+k)));
        if (!store(&c->pos[i], add(wide(c->pos[i]), scale(v, h))))
            return false;
    }
    return true;
}

/* Shared XPBD update for scalar constraints of either arity. */
static bool distance_solve(Cloth *c, struct zcl_dist_constraint *d, double h2)
{
    uint32_t ids[] = {d->a, d->b};
    D3 edge = sub(wide(c->pos[d->b]), wide(c->pos[d->a]));
    double l = length(edge);
    D3 normal = l ? scale(edge, 1/l) : (D3){1,0,0};
    D3 grad[] = {scale(normal,-1), normal};
    return zcl__cloth_project(c, 2, ids, grad, l-d->rest_len, d->compliance/h2, &d->lambda);
}

static bool volume_solve(Cloth *c, struct zcl_tet_constraint *t, double h2)
{
    D3 a = wide(c->pos[t->v[0]]);
    D3 b = sub(wide(c->pos[t->v[1]]), a);
    D3 d = sub(wide(c->pos[t->v[2]]), a);
    D3 e = sub(wide(c->pos[t->v[3]]), a);
    D3 grad[4];
    grad[1] = scale(cross(d,e), 1.0/6);
    grad[2] = scale(cross(e,b), 1.0/6);
    grad[3] = scale(cross(b,d), 1.0/6);
    grad[0] = scale(add(add(grad[1], grad[2]), grad[3]), -1);
    return zcl__cloth_project(c, 4, t->v, grad, dot(b,grad[1])-t->rest_vol,
                   t->compliance/h2, &t->lambda);
}

static D3 perpendicular(D3 axis)
{
    if (!length(axis))
        return (D3){1,0,0};
    D3 basis = fabs(axis.x) > fabs(axis.y) ? (D3){0,1,0} : (D3){1,0,0};
    D3 v = cross(axis, basis);
    return scale(v, 1/length(v));
}

static double contact(const struct zcl_collider *s, D3 p, D3 *normal)
{
    D3 offset = sub(p, wide(s->a));
    if (s->kind == ZCL_COL_PLANE) {
        *normal = scale(wide(s->b), 1/length(wide(s->b)));
        return -dot(offset, *normal);
    }
    D3 axis = {0};
    if (s->kind == ZCL_COL_CAPSULE) {
        axis = sub(wide(s->b), wide(s->a));
        double l2 = dot(axis, axis);
        if (l2 > 0) {
            double u = fmin(1, fmax(0, dot(offset, axis)/l2));
            offset = sub(offset, scale(axis, u));
        }
    }
    double l = length(offset);
    *normal = l ? scale(offset, 1/l) : perpendicular(axis);
    return s->radius-l;
}

static bool collide(Cloth *c, const struct zcl_collider *s)
{
    for (uint32_t i = 0; i < c->vert_count; ++i) {
        if (!c->inv_mass[i])
            continue;
        D3 p = wide(c->pos[i]), normal;
        double depth = contact(s, p, &normal);
        if (depth <= 0)
            continue;
        D3 motion = sub(p, wide(c->prev_pos[i]));
        D3 tangent = sub(motion, scale(normal, dot(motion, normal)));
        D3 projected = add(p, scale(normal, depth));
        if (!store(&c->pos[i], sub(projected, scale(tangent, s->friction))))
            return false;
    }
    return true;
}

static bool solve_nh(Cloth *c, const struct zcl_cloth_advanced *adv, double h2,
                     bool first)
{
    for (uint32_t i = 0; adv && i < adv->nh_count; ++i) {
        if (first)
            adv->nh[i].lambda_dev = adv->nh[i].lambda_vol = 0;
        if (!zcl__nh_solve(c, &adv->nh[i], h2))
            return false;
    }
    return true;
}

static bool solve_links(Cloth *c, const uint8_t *torn, double h2, bool first)
{
    for (uint32_t i = 0; i < c->constraint_count; ++i) {
        if (first)
            c->constraints[i].lambda = 0;
        if ((!torn || !torn[i]) && !distance_solve(c, &c->constraints[i], h2))
            return false;
    }
    for (uint32_t i = 0; i < c->tet_count; ++i) {
        if (first)
            c->tets[i].lambda = 0;
        if (!volume_solve(c, &c->tets[i], h2))
            return false;
    }
    return true;
}

static bool solve(Cloth *c, const struct zcl_cloth_advanced *adv,
                  const struct zcl_collider *shapes, uint32_t count,
                  double h2, uint32_t iters)
{
    const uint8_t *torn = adv ? adv->torn_flags : NULL;
    for (uint32_t k = 0; k < iters; ++k) {
        if (!solve_links(c, torn, h2, !k) || !solve_nh(c, adv, h2, !k))
            return false;
        for (uint32_t i = 0; i < count; ++i)
            if (!collide(c, &shapes[i]))
                return false;
    }
    return true;
}

static bool velocities(Cloth *c, double h)
{
    for (uint32_t i = 0; i < c->vert_count; ++i) {
        D3 motion = sub(wide(c->pos[i]), wide(c->prev_pos[i]));
        if (!store(&c->vel[i], scale(motion, (1.0-c->damping)/h)))
            return false;
    }
    return true;
}

static bool valid_step(const Cloth *c, const struct zcl_collider *shapes,
                       uint32_t count, float dt, uint32_t steps, uint32_t iters)
{
    if (!isfinite(dt) || dt <= 0 || !steps || !iters || (count && !shapes) ||
        !fits(count, sizeof(*shapes)) || !zcl__cloth_valid(c))
        return false;
    for (uint32_t i = 0; i < count; ++i)
        if (!valid_shape(&shapes[i]))
            return false;
    return true;
}

static bool valid_advanced(const Cloth *c, const struct zcl_cloth_advanced *adv)
{
    float tear = adv->tear_threshold;
    return (!adv->aero || zcl__aero_valid(c, adv->aero)) &&
        (!adv->selfcol || zcl__selfcol_valid(c, adv->selfcol)) &&
        zcl__nh_valid(c, adv->nh, adv->nh_count) &&
        (tear == 0 || (isfinite(tear) && tear > 1 &&
                       (adv->torn_flags || !c->constraint_count)));
}

static bool substep(Cloth *c, const struct zcl_cloth_advanced *adv,
                    const struct zcl_collider *shapes, uint32_t count,
                    double h, uint32_t iters)
{
    const struct zcl_aero *aero = adv ? adv->aero : NULL;
    if (aero && !zcl__aero_pass(c, aero, h))
        return false;
    if (!predict(c, h, !aero) || !solve(c, adv, shapes, count, h*h, iters) ||
        !velocities(c, h))
        return false;
    if (!adv)
        return true;
    if (adv->selfcol && !zcl__selfcol_pass(c, adv->selfcol, NULL))
        return false;
    if (adv->tear_threshold != 0)
        zcl__tear_pass(c, adv->tear_threshold, adv->torn_flags, adv->tear_report);
    return true;
}

bool zcl_cloth_step(Cloth *c, const struct zcl_collider *shapes, uint32_t count,
                    float dt, uint32_t steps, uint32_t iters)
{
    if (!valid_step(c, shapes, count, dt, steps, iters))
        return false;
    for (uint32_t i = 0; i < steps; ++i)
        if (!substep(c, NULL, shapes, count, (double)dt/steps, iters))
            return false;
    return true;
}

bool zcl_cloth_step_advanced(Cloth *c, const struct zcl_cloth_advanced *adv,
    const struct zcl_collider *shapes, uint32_t count, float dt, uint32_t steps,
    uint32_t iters)
{
    if (!adv || !valid_step(c, shapes, count, dt, steps, iters) ||
        !valid_advanced(c, adv))
        return false;
    if (adv->tear_report && adv->tear_threshold != 0)
        *adv->tear_report = (struct zcl_tear_report){0};
    for (uint32_t i = 0; i < steps; ++i)
        if (!substep(c, adv, shapes, count, (double)dt/steps, iters))
            return false;
    return true;
}
