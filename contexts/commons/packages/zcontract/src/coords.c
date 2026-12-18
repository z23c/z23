/* SPDX-License-Identifier: Apache-2.0 */
#include "zcontract/zcontract.h"

#include <float.h>
#include <math.h>

static_assert(FLT_RADIX == 2 && FLT_MANT_DIG == 24 && sizeof(float) == 4);
static_assert(DBL_MANT_DIG >= 53 && DBL_MAX_EXP > FLT_MAX_EXP);

struct zcontract_vec3d zcontract_enu_to_yup_vec3(struct zcontract_vec3d v)
{
    return (struct zcontract_vec3d){v.x, v.z, -v.y};
}

struct zcontract_vec3d zcontract_yup_to_enu_vec3(struct zcontract_vec3d v)
{
    return (struct zcontract_vec3d){v.x, -v.z, v.y};
}

/* A proper rotation changes only the vector part of a quaternion. */
struct zcontract_quatd zcontract_enu_to_yup_quat(struct zcontract_quatd q)
{
    return (struct zcontract_quatd){q.w, q.x, q.z, -q.y};
}

struct zcontract_quatd zcontract_yup_to_enu_quat(struct zcontract_quatd q)
{
    return (struct zcontract_quatd){q.w, q.x, -q.z, q.y};
}

struct zcontract_vec3d zcontract_zup_to_yup_vec3(struct zcontract_vec3d v)
{
    return zcontract_enu_to_yup_vec3(v);
}

struct zcontract_vec3d zcontract_yup_to_zup_vec3(struct zcontract_vec3d v)
{
    return zcontract_yup_to_enu_vec3(v);
}

static bool local_axis(double world, double origin, float *out)
{
    if (!isfinite(world) || !isfinite(origin))
        return false;
    if (signbit(world) != signbit(origin) && (fabs(world) > FLT_MAX || fabs(origin) > FLT_MAX))
        return false;
    double delta = world - origin;
    if (fabs(delta) > FLT_MAX)
        return false;
    *out = (float)delta;
    return true;
}

enum zcontract_err zcontract_world_to_cam_rel(struct zcontract_vec3d world,
                                              struct zcontract_vec3d origin,
                                              struct zcontract_vec3f *out)
{
    if (!out)
        return ZCONTRACT_INVALID_ARG;
    struct zcontract_vec3f v;
    if (!local_axis(world.x, origin.x, &v.x) || !local_axis(world.y, origin.y, &v.y) ||
        !local_axis(world.z, origin.z, &v.z))
        return ZCONTRACT_OUT_OF_RANGE;
    *out = v;
    return ZCONTRACT_OK;
}

static bool world_axis(float delta, double origin, double *out)
{
    if (!isfinite(delta) || !isfinite(origin))
        return false;
    if ((delta > 0 && origin == DBL_MAX) || (delta < 0 && origin == -DBL_MAX))
        return false;
    *out = origin + delta;
    return isfinite(*out);
}

enum zcontract_err zcontract_cam_rel_to_world(struct zcontract_vec3f relative,
                                              struct zcontract_vec3d origin,
                                              struct zcontract_vec3d *out)
{
    if (!out)
        return ZCONTRACT_INVALID_ARG;
    struct zcontract_vec3d v;
    if (!world_axis(relative.x, origin.x, &v.x) || !world_axis(relative.y, origin.y, &v.y) ||
        !world_axis(relative.z, origin.z, &v.z))
        return ZCONTRACT_OUT_OF_RANGE;
    *out = v;
    return ZCONTRACT_OK;
}

bool zcontract_si_finite_mass(double kg)
{
    return isfinite(kg) && kg > 0;
}

bool zcontract_si_finite_dt(double seconds)
{
    return isfinite(seconds) && seconds > 0;
}

bool zcontract_si_quat_unit(struct zcontract_quatd q)
{
    if (!(fabs(q.w) <= 2 && fabs(q.x) <= 2 && fabs(q.y) <= 2 && fabs(q.z) <= 2))
        return false;
    return fabs(q.w*q.w + q.x*q.x + q.y*q.y + q.z*q.z - 1) <= 1e-12;
}
