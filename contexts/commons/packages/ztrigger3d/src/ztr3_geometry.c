/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "ztr3_internal.h"

#include <math.h>

static bool vec_finite(struct zcol_vec3 v)
{
    return isfinite(v.x) && isfinite(v.y) && isfinite(v.z);
}

static bool box_valid(struct zcol_aabb b)
{
    return vec_finite(b.min) && vec_finite(b.max) && b.min.x <= b.max.x
        && b.min.y <= b.max.y && b.min.z <= b.max.z;
}

static bool shape_valid(const struct ztr3_volume_desc *d)
{
    switch (d->kind) {
    case ZTR3_BOX:
        return box_valid(d->shape.box);
    case ZTR3_SPHERE:
        return vec_finite(d->shape.sphere.center)
            && isfinite(d->shape.sphere.radius) && d->shape.sphere.radius >= 0;
    case ZTR3_CYLINDER:
        return vec_finite(d->shape.cylinder.center)
            && isfinite(d->shape.cylinder.radius) && d->shape.cylinder.radius >= 0
            && isfinite(d->shape.cylinder.height) && d->shape.cylinder.height >= 0;
    case ZTR3_CAPSULE:
        return vec_finite(d->shape.capsule.a) && vec_finite(d->shape.capsule.b)
            && isfinite(d->shape.capsule.radius) && d->shape.capsule.radius >= 0;
    default:
        return false;
    }
}

bool ztr3_desc_valid(const struct ztr3_volume_desc *d)
{
    if (!d || !isfinite(d->exit_pad_m) || d->exit_pad_m < 0
        || !isfinite(d->dwell_s) || d->dwell_s < 0
        || !isfinite(d->cooldown_s) || d->cooldown_s < 0) return false;
    if ((!d->scene) != (d->scene_node == ZSCENE_NODE_NULL)) return false;
    if (d->scene && !zscene_node_exists(d->scene, d->scene_node)) return false;
    return shape_valid(d);
}

bool ztr3_offset(const struct ztr3_volume_desc *d, double out[3])
{
    out[0] = out[1] = out[2] = 0.0;
    if (!d->scene) return true;
    float p[3], q[4], scale[3];
    if (!zscene_node_get_world_trs(d->scene, d->scene_node, p, q, scale)
        || !isfinite(p[0]) || !isfinite(p[1]) || !isfinite(p[2])) return false;
    out[0] = p[0];
    out[1] = p[1];
    out[2] = p[2];
    return true;
}

static bool box_inside(struct zcol_aabb b, struct zcol_vec3 p, double pad,
                       const double o[3])
{
    return (double)p.x >= (double)b.min.x + o[0] - pad
        && (double)p.x <= (double)b.max.x + o[0] + pad
        && (double)p.y >= (double)b.min.y + o[1] - pad
        && (double)p.y <= (double)b.max.y + o[1] + pad
        && (double)p.z >= (double)b.min.z + o[2] - pad
        && (double)p.z <= (double)b.max.z + o[2] + pad;
}

static double length_squared(double x, double y, double z)
{
    return x * x + y * y + z * z;
}

static bool sphere_inside(struct zcol_sphere s, struct zcol_vec3 p, double pad,
                          const double o[3])
{
    double radius = (double)s.radius + pad;
    return length_squared((double)p.x - s.center.x - o[0],
                          (double)p.y - s.center.y - o[1],
                          (double)p.z - s.center.z - o[2]) <= radius * radius;
}

static bool cylinder_inside(struct ztr3_cylinder c, struct zcol_vec3 p,
                            double pad, const double o[3])
{
    double radius = (double)c.radius + pad;
    double dy = (double)p.y - c.center.y - o[1];
    return fabs(dy) <= (double)c.height * 0.5 + pad
        && length_squared((double)p.x - c.center.x - o[0], 0,
                          (double)p.z - c.center.z - o[2]) <= radius * radius;
}

static bool capsule_inside(struct zcol_capsule c, struct zcol_vec3 p,
                           double pad, const double o[3])
{
    double ab[3] = {(double)c.b.x - c.a.x, (double)c.b.y - c.a.y,
                    (double)c.b.z - c.a.z};
    double ap[3] = {(double)p.x - c.a.x - o[0], (double)p.y - c.a.y - o[1],
                    (double)p.z - c.a.z - o[2]};
    double divisor = length_squared(ab[0], ab[1], ab[2]);
    double t = divisor > 0
        ? (ap[0] * ab[0] + ap[1] * ab[1] + ap[2] * ab[2]) / divisor : 0;
    if (t < 0) t = 0;
    if (t > 1) t = 1;
    double radius = (double)c.radius + pad;
    return length_squared(ap[0] - t * ab[0], ap[1] - t * ab[1],
                          ap[2] - t * ab[2]) <= radius * radius;
}

bool ztr3_inside(const struct ztr3_volume_desc *d, struct zcol_vec3 p,
                 float pad, const double o[3])
{
    switch (d->kind) {
    case ZTR3_BOX: return box_inside(d->shape.box, p, pad, o);
    case ZTR3_SPHERE: return sphere_inside(d->shape.sphere, p, pad, o);
    case ZTR3_CYLINDER: return cylinder_inside(d->shape.cylinder, p, pad, o);
    case ZTR3_CAPSULE: return capsule_inside(d->shape.capsule, p, pad, o);
    default: return false;
    }
}
