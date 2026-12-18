/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "joint_internal.h"

#include <float.h>
#include <math.h>

bool zjl_overlap(const void *a, size_t an, const void *b, size_t bn)
{
    uintptr_t x = (uintptr_t)a, y = (uintptr_t)b;
    return x <= y ? y - x < an : x - y < bn;
}

double zjl_dot(zik_vec a, zik_vec b)
{
    return a.x * b.x + a.y * b.y + a.z * b.z;
}

zik_vec zjl_cross(zik_vec a, zik_vec b)
{
    return (zik_vec){a.y * b.z - a.z * b.y, a.z * b.x - a.x * b.z,
                     a.x * b.y - a.y * b.x};
}

static double max_component(zik_vec v)
{
    if (!isfinite(v.x) || !isfinite(v.y) || !isfinite(v.z)) return NAN;
    return fmax(fabs(v.x), fmax(fabs(v.y), fabs(v.z)));
}

bool zjl_unit_vec(zik_vec v, zik_vec *out)
{
    double scale = max_component(v);
    if (!(scale > 0.0)) return false;
    v = (zik_vec){v.x / scale, v.y / scale, v.z / scale};
    double inv = 1.0 / sqrt(zjl_dot(v, v));
    *out = (zik_vec){v.x * inv, v.y * inv, v.z * inv};
    return true;
}

bool zjl_unit_quat(zdq_quat q, zdq_quat *out)
{
    double scale = max_component((zik_vec){q.x, q.y, q.z});
    if (!isfinite(scale) || !isfinite(q.w)) return false;
    scale = fmax(scale, fabs(q.w));
    if (scale == 0.0) return false;
    q = (zdq_quat){q.w / scale, q.x / scale, q.y / scale, q.z / scale};
    double inv = 1.0 / sqrt(q.w * q.w + q.x * q.x + q.y * q.y + q.z * q.z);
    *out = (zdq_quat){q.w * inv, q.x * inv, q.y * inv, q.z * inv};
    return true;
}

zdq_quat zjl_mul(zdq_quat a, zdq_quat b)
{
    return (zdq_quat){
        a.w*b.w - a.x*b.x - a.y*b.y - a.z*b.z,
        a.w*b.x + a.x*b.w + a.y*b.z - a.z*b.y,
        a.w*b.y - a.x*b.z + a.y*b.w + a.z*b.x,
        a.w*b.z + a.x*b.y - a.y*b.x + a.z*b.w
    };
}

zdq_quat zjl_inverse(zdq_quat q)
{
    return (zdq_quat){q.w, -q.x, -q.y, -q.z};
}

static zdq_quat negate(zdq_quat q)
{
    return (zdq_quat){-q.w, -q.x, -q.y, -q.z};
}

zdq_quat zjl_align(zdq_quat q, zdq_quat reference)
{
    double dot = q.w*reference.w + q.x*reference.x + q.y*reference.y + q.z*reference.z;
    return dot < 0.0 ? negate(q) : q;
}

double zjl_distance(zdq_quat a, zdq_quat b)
{
    zdq_quat error = zjl_mul(zjl_inverse(a), b);
    return 2.0 * atan2(hypot(hypot(error.x, error.y), error.z), fabs(error.w));
}

static zdq_quat canonical(zdq_quat q)
{
    if (q.w != 0.0) return q.w < 0.0 ? negate(q) : q;
    if (q.x != 0.0) return q.x < 0.0 ? negate(q) : q;
    if (q.y != 0.0) return q.y < 0.0 ? negate(q) : q;
    return q.z < 0.0 ? negate(q) : q;
}

void zjl_split(zdq_quat q, zik_vec axis, double fallback, double singular,
               zdq_quat *swing, zdq_quat *twist)
{
    q = canonical(q);
    double t = zjl_dot((zik_vec){q.x, q.y, q.z}, axis);
    double norm = hypot(q.w, t);
    double w = cos(0.5 * fallback), v = sin(0.5 * fallback);
    if (norm > singular) {
        w = q.w / norm;
        v = t / norm;
    }
    *twist = (zdq_quat){w, v * axis.x, v * axis.y, v * axis.z};
    *swing = zjl_mul(q, zjl_inverse(*twist));
}

enum zcontract_err zjl_decompose(zdq_quat rotation, zik_vec axis,
                                zdq_quat *swing, zdq_quat *twist)
{
    if (!swing || !twist || zjl_overlap(swing, sizeof *swing, twist, sizeof *twist))
        return ZCONTRACT_INVALID_ARG;
    if (!zjl_unit_quat(rotation, &rotation) || !zjl_unit_vec(axis, &axis))
        return ZCONTRACT_INVALID_ARG;
    zjl_split(rotation, axis, 0.0, 8.0 * DBL_EPSILON, swing, twist);
    return ZCONTRACT_OK;
}

zdq_quat zjl_from_anim(zanim_quat q)
{
    return (zdq_quat){q.w, q.x, q.y, q.z};
}
