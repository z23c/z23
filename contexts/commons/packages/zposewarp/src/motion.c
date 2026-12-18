/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "warp_internal.h"
#include "zposeblend/zposeblend.h"

static bool valid_spine(const pw_frame *f, const zpw_orientation *map)
{
    if (!map || !map->spine || !map->weights || !map->count || map->count >= f->rig.count)
        return false;
    uint32_t parent = map->pelvis;
    if (parent >= f->rig.count)
        return false;
    double sum = 0;
    for (size_t i = 0; i < map->count; ++i) {
        uint32_t joint = map->spine[i];
        double weight = map->weights[i];
        if (joint >= f->rig.count || f->rig.bones[joint].parent_idx != (int32_t)parent ||
            !(weight >= 0 && weight <= 1))
            return false;
        parent = joint;
        sum += weight;
    }
    return fabs(sum-1) <= 1e-6 && pw_below(f, map->head, parent);
}

static double heading(zanim_quat rotation)
{
    pw_vec forward = pw_rotate(rotation, (pw_vec){0,0,1});
    if (hypot(forward.x, forward.z) > 1e-6)
        return atan2(forward.x, forward.z);
    pw_vec right = pw_rotate(rotation, (pw_vec){1,0,0});
    return atan2(-right.z, right.x);
}

static void yaw_joint(pw_frame *f, uint32_t joint, double angle)
{
    zanim_quat parent = pw_parent(f, joint);
    zanim_quat local = pw_mul(pw_inv(parent), pw_mul(pw_yaw(angle), parent));
    f->local[joint].r = pw_mul(local, f->local[joint].r);
}

zpw_status zpw_orientation_warp(zpw_rig rig, const zpw_orientation *map,
                                 zanim_vec3 velocity, double aim_yaw, double blend)
{
    pw_frame f;
    if (!pw_begin(&f, rig) || !valid_spine(&f, map) || !pw_finite(pw_from(velocity)) ||
        !isfinite(aim_yaw) || !(blend >= 0 && blend <= 1))
        return ZPW_INVALID;
    double lower = 0;
    if (velocity.x != 0 || velocity.z != 0)
        lower = blend*pw_wrap(atan2(velocity.x, velocity.z) - heading(f.world[map->pelvis].r));
    /* World-Y yaw corrections commute, so the sampled parent frames suffice. */
    double upper = pw_wrap(pw_wrap(aim_yaw) - heading(f.world[map->head].r) - lower);
    yaw_joint(&f, map->pelvis, lower);
    double sum = 0;
    for (size_t i = 0; i < map->count; ++i)
        sum += map->weights[i];
    for (size_t i = 0; i < map->count; ++i)
        yaw_joint(&f, map->spine[i], upper*(map->weights[i]/sum));
    return pw_commit(&f, ZPW_OK);
}

static bool valid_root(zpw_root root)
{
    return pw_finite(pw_from(root.position)) && isfinite(root.yaw);
}

zpw_status zpw_trajectory_warp(zpw_root sample, zpw_root end, zpw_root target,
                               double time, double duration, zpw_root *out)
{
    if (!out || !valid_root(sample) || !valid_root(end) || !valid_root(target) ||
        !isfinite(time) || !isfinite(duration) || duration <= 0)
        return ZPW_INVALID;
    if (time <= 0) {
        *out = sample;
        return ZPW_OK;
    }
    /* Evaluate the complement on a normalized window so derivatives do not
     * depend on the scale of the caller's time unit. */
    zp_motion ease;
    if (!zp_quintic((zp_motion){.x = 1}, 1, fmin(time/duration, 1), &ease))
        return ZPW_INVALID;
    double weight = 1-ease.x;
    pw_vec uncorrected = {
        fma(-weight, end.position.x, sample.position.x),
        fma(-weight, end.position.y, sample.position.y),
        fma(-weight, end.position.z, sample.position.z)
    };
    pw_vec position = pw_add(uncorrected, pw_scale(pw_from(target.position), weight));
    if (!pw_fits(position))
        return ZPW_INVALID;
    double turn = pw_wrap(pw_wrap(target.yaw) - pw_wrap(end.yaw));
    *out = (zpw_root){pw_to(position), pw_wrap(pw_wrap(sample.yaw) + weight*turn)};
    return ZPW_OK;
}
