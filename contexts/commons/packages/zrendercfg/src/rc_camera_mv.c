/* SPDX-License-Identifier: Apache-2.0 */
/* purpose: Camera-relative transforms, reversed depth and temporal reprojection. */
#include "zrc_internal.h"
#include <float.h>

static zrc_vec3 difference(zrc_vec3 a, zrc_vec3 b)
{
    return (zrc_vec3){a.x - b.x, a.y - b.y, a.z - b.z};
}

bool zrc_relative(zrc_vec3 world, zrc_vec3 camera, zrc_gpu3 *out)
{
    zrc_vec3 d = difference(world, camera);
    if (!out || !zrc_finite(d) || fabs(d.x) > FLT_MAX ||
        fabs(d.y) > FLT_MAX || fabs(d.z) > FLT_MAX)
        return false;
    *out = (zrc_gpu3){(float)d.x, (float)d.y, (float)d.z};
    return true;
}

static bool positive(double x)
{
    return isfinite(x) && x > 0;
}

bool zrc_projection(double vertical_fov, double aspect, double near_m, zrc_mat4 *out)
{
    if (!out || !positive(near_m) || !positive(aspect) ||
        !positive(vertical_fov) || vertical_fov >= ZRC_PI)
        return false;
    double slope = tan(vertical_fov / 2);
    if (!positive(slope))
        return false;
    double sy = 1 / slope, sx = sy / aspect;
    if (!positive(sy) || !positive(sx))
        return false;
    *out = (zrc_mat4){{{sx, 0, 0, 0}, {0, sy, 0, 0},
                       {0, 0, 0, near_m}, {0, 0, -1, 0}}};
    return true;
}

bool zrc_depth(double near_m, double view_z, double *out)
{
    return positive(near_m) && view_z <= -near_m && zrc_scalar(near_m / -view_z, out);
}

static bool project(const zrc_frame *f, zrc_vec3 local, zrc_vec3 *ndc)
{
    zrc_mat4 p;
    if (!zrc_projection(f->vertical_fov, f->aspect, f->near_m, &p))
        return false;
    zrc_vec3 d = difference(f->model_world, f->camera_world);
    zrc_vec3 offset = zrc_mul(f->model_to_world, local);
    zrc_vec3 rel = {d.x + offset.x, d.y + offset.y, d.z + offset.z};
    zrc_vec3 v = zrc_mul(f->world_to_view, rel);
    if (!zrc_finite(v) || !zrc_depth(f->near_m, v.z, &ndc->z))
        return false;
    ndc->x = (v.x / -v.z) * p.m[0][0];
    ndc->y = (v.y / -v.z) * p.m[1][1];
    return zrc_finite(*ndc);
}

bool zrc_velocity(const zrc_frame *prev, const zrc_frame *curr,
                  zrc_vec3 local, zrc_motion *out)
{
    if (!zrc_disjoint(prev, sizeof *prev, out, sizeof *out) ||
        !zrc_disjoint(curr, sizeof *curr, out, sizeof *out))
        return false;
    zrc_vec3 a, b;
    if (!project(prev, local, &a) || !project(curr, local, &b))
        return false;
    zrc_vec3 delta = difference(b, a);
    if (!zrc_finite(delta))
        return false;
    *out = (zrc_motion){delta.x, delta.y, b.z, delta.z};
    return true;
}
