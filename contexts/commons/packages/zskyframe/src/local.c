/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zskyframe/zskyframe.h"

#include <math.h>

struct zcontract_vec3d zsf_enu_to_yup(struct zair_vec3 v)
{
    return zcontract_enu_to_yup_vec3((struct zcontract_vec3d){v.x, v.y, v.z});
}

struct zair_vec3 zsf_yup_to_enu(struct zcontract_vec3d v)
{
    struct zcontract_vec3d enu = zcontract_yup_to_enu_vec3(v);
    return (struct zair_vec3){enu.x, enu.y, enu.z};
}

struct zsf_pose zsf_aircraft_to_yup(const struct zair_state *state)
{
    struct zair_quat q = state->ori;
    return (struct zsf_pose){
        zsf_enu_to_yup(state->pos_m),
        zsf_enu_to_yup(state->vel_mps),
        zcontract_enu_to_yup_quat((struct zcontract_quatd){q.w, q.x, q.y, q.z})
    };
}

void zsf_yup_to_aircraft(struct zsf_pose pose, struct zair_state *state)
{
    struct zcontract_quatd q = zcontract_yup_to_enu_quat(pose.attitude);
    state->pos_m = zsf_yup_to_enu(pose.position_m);
    state->vel_mps = zsf_yup_to_enu(pose.velocity_mps);
    state->ori = (struct zair_quat){q.w, q.x, q.y, q.z};
}

enum zcontract_err zsf_camera_rel(struct zcontract_vec3d world_m,
                                  struct zcontract_vec3d camera_m,
                                  struct zcontract_vec3f *out)
{
    return zcontract_world_to_cam_rel(world_m, camera_m, out);
}

bool zsf_camera_view(struct zcontract_quatd q, float out[16])
{
    if (!out || !zcontract_si_quat_unit(q))
        return false;
    double xx = q.x * q.x, yy = q.y * q.y, zz = q.z * q.z;
    double xy = q.x * q.y, xz = q.x * q.z, yz = q.y * q.z;
    double wx = q.w * q.x, wy = q.w * q.y, wz = q.w * q.z;
    /* Store the inverse rotation in column-major order. */
    out[0] = (float)(1.0 - 2.0 * (yy + zz));
    out[1] = (float)(2.0 * (xy - wz));
    out[2] = (float)(2.0 * (xz + wy));
    out[3] = 0.0f;
    out[4] = (float)(2.0 * (xy + wz));
    out[5] = (float)(1.0 - 2.0 * (xx + zz));
    out[6] = (float)(2.0 * (yz - wx));
    out[7] = 0.0f;
    out[8] = (float)(2.0 * (xz - wy));
    out[9] = (float)(2.0 * (yz + wx));
    out[10] = (float)(1.0 - 2.0 * (xx + yy));
    out[11] = 0.0f;
    out[12] = 0.0f;
    out[13] = 0.0f;
    out[14] = 0.0f;
    out[15] = 1.0f;
    return true;
}

static bool finite_vec(struct zcontract_vec3d v)
{
    return isfinite(v.x) && isfinite(v.y) && isfinite(v.z);
}

static struct zcontract_vec3d relative(struct zcontract_vec3d point,
                                       struct zcontract_vec3d origin)
{
    return (struct zcontract_vec3d){point.x - origin.x, point.y - origin.y, point.z - origin.z};
}

enum zsf_rebase_result zsf_region_rebase(struct zsf_region *region,
                                        struct zcontract_vec3d focus_m,
                                        struct zsf_body *bodies, size_t count)
{
    if (!region || (count && !bodies) || !finite_vec(focus_m) ||
        !finite_vec(region->origin_m) || !isfinite(region->radius_m) || region->radius_m <= 0.0)
        return ZSF_REBASE_INVALID;
    struct zcontract_vec3d offset = relative(focus_m, region->origin_m);
    bool rebase = hypot(hypot(offset.x, offset.y), offset.z) > region->radius_m;
    struct zcontract_vec3d target = rebase ? focus_m : region->origin_m;
    for (size_t i = 0; i < count; ++i) {
        if (!finite_vec(relative(bodies[i].world_m, target)))
            return ZSF_REBASE_INVALID;
    }
    for (size_t i = 0; i < count; ++i)
        bodies[i].local_m = relative(bodies[i].world_m, target);
    if (!rebase)
        return ZSF_REBASE_UNCHANGED;
    region->origin_m = focus_m;
    return ZSF_REBASED;
}

bool zsf_terrain_clearance(const ztl_grid *terrain, struct zcontract_vec3d point,
                           double *out_m)
{
    ztl_surface surface;
    if (!out_m || !isfinite(point.y) || !ztl_sample(terrain, point.x, point.z, &surface))
        return false;
    double clearance = point.y - surface.height;
    if (!isfinite(clearance))
        return false;
    *out_m = clearance;
    return true;
}

bool zsf_atmosphere_at(const struct zsf_frame *frame, struct zcontract_vec3d point,
                       double isa_datum_m, struct zsf_atmosphere *out)
{
    struct zsf_geodetic geo;
    if (!frame || !out || !zsf_ecef_to_geodetic(zsf_yup_to_ecef(frame, point), &geo))
        return false;
    struct zsf_atmosphere at = {
        .ellipsoid_height_m = geo.height_m,
        .isa_altitude_m = geo.height_m - isa_datum_m
    };
    if (!zair_isa_density(at.isa_altitude_m, &at.density_kgm3, &at.temperature_k))
        return false;
    *out = at;
    return true;
}
