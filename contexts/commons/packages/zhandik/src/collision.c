/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

static bool positive(double x) { return isfinite(x) && x > 0; }

static bool dimensions_valid(const struct zhandik_target *t)
{
    if (!isfinite(t->radius_m) || !isfinite(t->half_length_m) ||
        !finite_vec(t->half_extents_m)) return false;
    switch (t->shape) {
    case ZHANDIK_CYLINDER: return positive(t->radius_m) && positive(t->half_length_m);
    case ZHANDIK_SPHERE: return positive(t->radius_m);
    case ZHANDIK_BOX:
        return positive(t->half_extents_m.x) && positive(t->half_extents_m.y) &&
               positive(t->half_extents_m.z);
    case ZHANDIK_PLANE: return true;
    }
    return false;
}

bool hand_surface_init(const struct zhandik_target *t, struct hand_surface *s)
{
    zdq_quat q = t->rotation;
    struct zcontract_quatd quat = {q.w, q.x, q.y, q.z};
    zdq_pose pose, inverse;
    if (!finite_vec(t->center) || !dimensions_valid(t) ||
        !zcontract_si_quat_unit(quat) || !zdq_make(q, (vec){0}, &pose) ||
        !zdq_inverse(pose, &inverse) || !zdq_to_matrix(inverse, &s->to_target))
        return false;
    s->target = *t;
    return true;
}

static vec target_point(const struct hand_surface *s, vec p)
{
    return direction(&s->to_target, sub(p, s->target.center));
}

static double signed_distance(const struct zhandik_target *t, vec p)
{
    vec q;
    switch (t->shape) {
    case ZHANDIK_PLANE: return p.y;
    case ZHANDIK_SPHERE: return length(p) - t->radius_m;
    case ZHANDIK_CYLINDER:
        q = (vec){fabs(p.x) - t->half_length_m, hypot(p.y, p.z) - t->radius_m, 0};
        return hypot(fmax(0, q.x), fmax(0, q.y)) + fmin(0, fmax(q.x, q.y));
    case ZHANDIK_BOX:
        q = sub((vec){fabs(p.x), fabs(p.y), fabs(p.z)}, t->half_extents_m);
        return length((vec){fmax(q.x, 0), fmax(q.y, 0), fmax(q.z, 0)}) +
               fmin(0, fmax(q.x, fmax(q.y, q.z)));
    }
    return NAN;
}

double hand_clearance(const struct hand_surface *s, vec goal_point)
{
    return signed_distance(&s->target, target_point(s, goal_point));
}

static vec nearest(vec a, vec b, vec p)
{
    vec axis;
    vec segment = sub(b, a);
    if (!hand_unit(segment, &axis)) return a;
    return add(a, scale(axis, clamp(dot(sub(p, a), axis), 0, length(segment))));
}

/* Convex signed distance along a segment. Subtract the remaining interval's
 * Lipschitz error to certify a lower bound, even when the minimum is flat. */
static double convex_minimum(const struct zhandik_target *t, vec a, vec delta)
{
    double lo = 0, hi = 1;
    for (unsigned i = 0; i < 48; ++i) {
        double third = (hi - lo) / 3;
        double u = lo + third, v = hi - third;
        if (signed_distance(t, add(a, scale(delta, u))) <=
            signed_distance(t, add(a, scale(delta, v)))) hi = v;
        else lo = u;
    }
    return signed_distance(t, add(a, scale(delta, (lo + hi) / 2))) -
           length(delta) * (hi - lo) / 2;
}

static double segment_gap(const struct zhandik_target *t, vec a, vec b)
{
    double endpoints = fmin(signed_distance(t, a), signed_distance(t, b));
    if (t->shape == ZHANDIK_PLANE) return endpoints;
    if (t->shape == ZHANDIK_SPHERE) return length(nearest(a, b, (vec){0})) - t->radius_m;
    if (t->shape == ZHANDIK_CYLINDER && fmax(fabs(a.x), fabs(b.x)) <= t->half_length_m) {
        a.x = b.x = 0;
        return length(nearest(a, b, (vec){0})) - t->radius_m;
    }
    vec delta = sub(b, a);
    return convex_minimum(t, a, delta);
}

double hand_surface_gap(const struct hand_surface *s, const struct hand_path *path,
                        const struct hand_chain *chain, vec shift)
{
    vec point[ZHANDIK_JOINTS + 1];
    for (unsigned j = 0; j <= ZHANDIK_JOINTS; ++j) {
        point[j] = target_point(s, add(chain->point[j], shift));
        if (!finite_vec(point[j])) return NAN;
    }
    double gap = signed_distance(&s->target, point[ZHANDIK_JOINTS]) - path->finger->tip_radius_m;
    for (unsigned j = 0; j < ZHANDIK_JOINTS; ++j) {
        double lower = fmin(signed_distance(&s->target, point[j]),
                            signed_distance(&s->target, point[j + 1])) -
                       path->finger->bone_radius_m - length(sub(point[j + 1], point[j])) * .5;
        if (lower < gap)
            gap = fmin(gap, segment_gap(&s->target, point[j], point[j + 1]) -
                            path->finger->bone_radius_m);
    }
    return gap;
}

static double interior_distance(vec a, vec b, vec c, vec d)
{
    vec u, v;
    if (!hand_unit(sub(b, a), &u) || !hand_unit(sub(d, c), &v)) return INFINITY;
    vec n = cross(u, v);
    double determinant = dot(n, n);
    if (determinant == 0) return INFINITY;
    vec w = sub(c, a);
    double s = dot(cross(w, v), n) / determinant;
    double t = dot(cross(w, u), n) / determinant;
    if (s < 0 || s > length(sub(b, a)) || t < 0 || t > length(sub(d, c)))
        return INFINITY;
    return length(sub(scale(u, s), add(w, scale(v, t))));
}

static double capsule_gap(const struct hand_chain *a, unsigned i, double ar,
                          const struct hand_chain *b, unsigned j, double br)
{
    vec p = a->point[i], q = a->point[i + (i < ZHANDIK_JOINTS)];
    vec r = b->point[j], s = b->point[j + (j < ZHANDIK_JOINTS)];
    double endpoints = fmin(length(sub(p, nearest(r, s, p))),
                            length(sub(q, nearest(r, s, q))));
    endpoints = fmin(endpoints, length(sub(r, nearest(p, q, r))));
    endpoints = fmin(endpoints, length(sub(s, nearest(p, q, s))));
    return fmin(endpoints, interior_distance(p, q, r, s)) - ar - br;
}

static double pair_gap(const struct hand_path *a, const struct hand_chain *ac,
                       const struct hand_path *b, const struct hand_chain *bc)
{
    double gap = INFINITY;
    for (unsigned i = 0; i <= ZHANDIK_JOINTS; ++i) {
        double ar = i == ZHANDIK_JOINTS ? a->finger->tip_radius_m : a->finger->bone_radius_m;
        for (unsigned j = ac == bc ? i + 2 : 0; j <= ZHANDIK_JOINTS; ++j) {
            double br = j == ZHANDIK_JOINTS ? b->finger->tip_radius_m : b->finger->bone_radius_m;
            gap = fmin(gap, capsule_gap(ac, i, ar, bc, j, br));
        }
    }
    return gap;
}

double hand_self_gap(const struct hand_path paths[ZHANDIK_DIGITS],
                     const struct hand_chain chains[ZHANDIK_DIGITS])
{
    double gap = INFINITY;
    for (unsigned i = 0; i < ZHANDIK_DIGITS; ++i)
        for (unsigned j = i; j < ZHANDIK_DIGITS; ++j)
            gap = fmin(gap, pair_gap(&paths[i], &chains[i], &paths[j], &chains[j]));
    return gap;
}
