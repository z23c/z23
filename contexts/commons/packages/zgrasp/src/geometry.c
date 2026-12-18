/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

bool zg_finite(zg_vec3 v)
{
    return isfinite(v.x) && isfinite(v.y) && isfinite(v.z);
}

bool zg_unit(zg_vec3 v, zg_vec3 *out)
{
    double m = zg_max_abs(v);
    if (!zg_finite(v) || m == 0) return false;
    v = (zg_vec3){v.x / m, v.y / m, v.z / m};
    *out = zg_scale(v, 1 / sqrt(zg_dot(v, v)));
    return true;
}

bool zg_valid_pose(const zg_pose *p)
{
    if (!p || !zg_finite(p->pos)) return false;
    zg_quat q = p->quat_xyzw;
    return zcontract_si_quat_unit((struct zcontract_quatd){q.w, q.x, q.y, q.z});
}

static zg_quat normalized(zg_quat q)
{
    double m = sqrt(q.x*q.x + q.y*q.y + q.z*q.z + q.w*q.w);
    return (zg_quat){q.x/m, q.y/m, q.z/m, q.w/m};
}

zg_vec3 zg_rotate(zg_quat q, zg_vec3 v)
{
    q = normalized(q);
    zg_vec3 imaginary = {q.x, q.y, q.z};
    zg_vec3 t = zg_scale(zg_cross(imaginary, v), 2);
    return zg_add(v, zg_add(zg_scale(t, q.w), zg_cross(imaginary, t)));
}

zg_vec3 zg_unrotate(zg_quat q, zg_vec3 v)
{
    return zg_rotate((zg_quat){-q.x, -q.y, -q.z, q.w}, v);
}

zg_quat zg_basis_quat(zg_vec3 x, zg_vec3 y, zg_vec3 z)
{
    /* Use the largest quaternion component as the divisor. */
    const double diagonal[] = {1+x.x-y.y-z.z, 1-x.x+y.y-z.z,
                               1-x.x-y.y+z.z, 1+x.x+y.y+z.z};
    const zg_quat numerators[] = {
        {diagonal[0], x.y+y.x, x.z+z.x, y.z-z.y},
        {x.y+y.x, diagonal[1], y.z+z.y, z.x-x.z},
        {x.z+z.x, y.z+z.y, diagonal[2], x.y-y.x},
        {y.z-z.y, z.x-x.z, x.y-y.x, diagonal[3]},
    };
    unsigned best = 0;
    for (unsigned i = 1; i < 4; ++i)
        if (diagonal[i] > diagonal[best]) best = i;
    return normalized(numerators[best]);
}

static bool positive(double v)
{
    return isfinite(v) && v > 0;
}

double zg_bound(const zg_shape *s)
{
    switch (s->kind) {
    case ZG_BOX: {
        zg_vec3 h = s->box_half_extents_m;
        return positive(h.x) && positive(h.y) && positive(h.z) ? zg_max_abs(h) : 0;
    }
    case ZG_CYLINDER:
        if (!positive(s->cylinder.radius_m) || !positive(s->cylinder.half_height_m)) return 0;
        return fmax(s->cylinder.radius_m, s->cylinder.half_height_m);
    case ZG_SPHERE:
        return positive(s->sphere_radius_m) ? s->sphere_radius_m : 0;
    case ZG_TORUS_HANDLE:
        if (!positive(s->torus.major_radius_m) || !positive(s->torus.tube_radius_m) ||
            s->torus.tube_radius_m >= s->torus.major_radius_m) return 0;
        return s->torus.major_radius_m + s->torus.tube_radius_m;
    }
    return 0;
}

double zg_width(const zg_shape *s)
{
    switch (s->kind) {
    case ZG_BOX: return 2 * s->box_half_extents_m.x;
    case ZG_CYLINDER: return 2 * s->cylinder.radius_m;
    case ZG_SPHERE: return 2 * s->sphere_radius_m;
    case ZG_TORUS_HANDLE: return 2 * s->torus.tube_radius_m;
    }
    return 0;
}

double zg_min_dimension(const zg_shape *s)
{
    switch (s->kind) {
    case ZG_BOX: {
        zg_vec3 h = s->box_half_extents_m;
        return fmin(h.x, fmin(h.y, h.z));
    }
    case ZG_CYLINDER: return fmin(s->cylinder.radius_m, s->cylinder.half_height_m);
    case ZG_SPHERE: return s->sphere_radius_m;
    case ZG_TORUS_HANDLE: return s->torus.tube_radius_m;
    }
    return 0;
}

static double outside_corner(double a, double b)
{
    return hypot(fmax(a, 0), fmax(b, 0)) + fmin(fmax(a, b), 0);
}

static double local_distance(const zg_shape *s, zg_vec3 p)
{
    switch (s->kind) {
    case ZG_BOX: {
        zg_vec3 d = zg_sub((zg_vec3){fabs(p.x), fabs(p.y), fabs(p.z)}, s->box_half_extents_m);
        double outside = hypot(hypot(fmax(d.x, 0), fmax(d.y, 0)), fmax(d.z, 0));
        return outside + fmin(fmax(d.x, fmax(d.y, d.z)), 0);
    }
    case ZG_CYLINDER:
        return outside_corner(hypot(p.x, p.z) - s->cylinder.radius_m,
                              fabs(p.y) - s->cylinder.half_height_m);
    case ZG_SPHERE:
        return hypot(hypot(p.x, p.z), p.y) - s->sphere_radius_m;
    case ZG_TORUS_HANDLE:
        return hypot(hypot(p.x, p.z) - s->torus.major_radius_m, p.y) -
               s->torus.tube_radius_m;
    }
    return NAN;
}

zg_status zg_signed_distance(const zg_pose *pose, const zg_shape *shape,
                             zg_vec3 world_point, double *out_m)
{
    if (!out_m || !shape || !zg_valid_pose(pose) || !zg_finite(world_point))
        return ZG_INVALID;
    double bound = zg_bound(shape);
    if (!(bound > 0) || !isfinite(bound)) return ZG_INVALID;
    zg_vec3 point = zg_unrotate(pose->quat_xyzw, zg_sub(world_point, pose->pos));
    if (!zg_finite(point)) return ZG_INVALID;
    double distance = local_distance(shape, point);
    if (!isfinite(distance)) return ZG_INVALID;
    *out_m = distance;
    return ZG_OK;
}
