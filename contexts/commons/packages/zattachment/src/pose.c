/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zattachment/zattachment.h"

#include <math.h>

static enum zatt_err pose_check(zatt_pose p)
{
    if (!isfinite(p.position.x) || !isfinite(p.position.y) ||
        !isfinite(p.position.z) || !isfinite(p.rotation.w) ||
        !isfinite(p.rotation.x) || !isfinite(p.rotation.y) ||
        !isfinite(p.rotation.z) || !isfinite(p.scale))
        return ZATT_NON_FINITE;
    if (p.scale <= 0.0)
        return ZATT_INVALID_ARG;
    double norm = p.rotation.w * p.rotation.w + p.rotation.x * p.rotation.x +
                  p.rotation.y * p.rotation.y + p.rotation.z * p.rotation.z;
    if (!isfinite(norm))
        return ZATT_NON_FINITE;
    return fabs(norm - 1.0) <= 1e-9 ? ZATT_OK : ZATT_INVALID_ARG;
}

zatt_pose zatt_pose_identity(void)
{
    return (zatt_pose){.rotation = {.w = 1.0}, .scale = 1.0};
}

bool zatt_pose_is_valid(zatt_pose pose)
{
    return pose_check(pose) == ZATT_OK;
}

static zatt_vec3 rotate(zatt_quat q, zatt_vec3 v)
{
    zatt_vec3 axis = {q.x, q.y, q.z};
    zatt_vec3 u = {axis.y * v.z - axis.z * v.y,
                   axis.z * v.x - axis.x * v.z,
                   axis.x * v.y - axis.y * v.x};
    zatt_vec3 cross = {axis.y * u.z - axis.z * u.y,
                       axis.z * u.x - axis.x * u.z,
                       axis.x * u.y - axis.y * u.x};
    return (zatt_vec3){v.x + 2.0 * (q.w * u.x + cross.x),
                       v.y + 2.0 * (q.w * u.y + cross.y),
                       v.z + 2.0 * (q.w * u.z + cross.z)};
}

static zatt_quat multiply(zatt_quat a, zatt_quat b)
{
    return (zatt_quat){
        a.w * b.w - a.x * b.x - a.y * b.y - a.z * b.z,
        a.w * b.x + a.x * b.w + a.y * b.z - a.z * b.y,
        a.w * b.y - a.x * b.z + a.y * b.w + a.z * b.x,
        a.w * b.z + a.x * b.y - a.y * b.x + a.z * b.w
    };
}

static enum zatt_err normalize(zatt_quat *q)
{
    double norm = q->w * q->w + q->x * q->x + q->y * q->y + q->z * q->z;
    if (!isfinite(norm) || norm <= 0.0)
        return ZATT_NON_FINITE;
    double inverse = 1.0 / sqrt(norm);
    *q = (zatt_quat){q->w * inverse, q->x * inverse,
                     q->y * inverse, q->z * inverse};
    return ZATT_OK;
}

enum zatt_err zatt_pose_compose(zatt_pose parent, zatt_pose child,
                                zatt_pose *out)
{
    if (!out)
        return ZATT_INVALID_ARG;
    enum zatt_err error = pose_check(parent);
    if (error == ZATT_OK)
        error = pose_check(child);
    if (error != ZATT_OK)
        return error;
    zatt_vec3 scaled = {parent.scale * child.position.x,
                        parent.scale * child.position.y,
                        parent.scale * child.position.z};
    zatt_vec3 rotated = rotate(parent.rotation, scaled);
    zatt_pose result = {
        .position = {parent.position.x + rotated.x,
                     parent.position.y + rotated.y,
                     parent.position.z + rotated.z},
        .rotation = multiply(parent.rotation, child.rotation),
        .scale = parent.scale * child.scale
    };
    error = normalize(&result.rotation);
    if (error != ZATT_OK || !isfinite(result.position.x) ||
        !isfinite(result.position.y) || !isfinite(result.position.z) ||
        !isfinite(result.scale))
        return ZATT_NON_FINITE;
    if (result.scale <= 0.0)
        return ZATT_OVERFLOW;
    *out = result;
    return ZATT_OK;
}
