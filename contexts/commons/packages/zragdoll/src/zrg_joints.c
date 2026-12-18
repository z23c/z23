/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 *
 * Angular limits (swing cones, torso twist, elbow and knee hinges) and the
 * proportional-derivative upright posture drive.
 */
#include "zrg_math.h"

const struct zrg_bone zrg_bones[ZRG_BONE_COUNT] = {
    {ZRG_PELVIS, ZRG_SPINE}, {ZRG_SPINE, ZRG_CHEST}, {ZRG_CHEST, ZRG_HEAD},
    {ZRG_CHEST, ZRG_L_UPPER_ARM}, {ZRG_L_UPPER_ARM, ZRG_L_FOREARM},
    {ZRG_L_FOREARM, ZRG_L_HAND},
    {ZRG_CHEST, ZRG_R_UPPER_ARM}, {ZRG_R_UPPER_ARM, ZRG_R_FOREARM},
    {ZRG_R_FOREARM, ZRG_R_HAND},
    {ZRG_PELVIS, ZRG_L_THIGH}, {ZRG_L_THIGH, ZRG_L_SHIN},
    {ZRG_L_SHIN, ZRG_L_FOOT},
    {ZRG_PELVIS, ZRG_R_THIGH}, {ZRG_R_THIGH, ZRG_R_SHIN},
    {ZRG_R_SHIN, ZRG_R_FOOT},
};

/* Hidden braces that keep the shoulder girdle and hip block in shape. */
const struct zrg_bone zrg_struts[ZRG_STRUT_COUNT] = {
    {ZRG_L_UPPER_ARM, ZRG_R_UPPER_ARM}, {ZRG_SPINE, ZRG_L_UPPER_ARM},
    {ZRG_SPINE, ZRG_R_UPPER_ARM}, {ZRG_L_THIGH, ZRG_R_THIGH},
    {ZRG_SPINE, ZRG_L_THIGH}, {ZRG_SPINE, ZRG_R_THIGH},
};

/* flex_sign selects the bend direction about the body's leftward axis:
 * knees fold backward, elbows forward. */
const struct zrg_hinge zrg_hinges[ZRG_HINGE_COUNT] = {
    {ZRG_L_UPPER_ARM, ZRG_L_FOREARM, ZRG_L_HAND, -1.0, 2.6},
    {ZRG_R_UPPER_ARM, ZRG_R_FOREARM, ZRG_R_HAND, -1.0, 2.6},
    {ZRG_L_THIGH, ZRG_L_SHIN, ZRG_L_FOOT, 1.0, 2.5},
    {ZRG_R_THIGH, ZRG_R_SHIN, ZRG_R_FOOT, 1.0, 2.5},
};

static V segment(const struct zrg_ragdoll *r, int a, int b, V fallback)
{
    return v_unit(v_sub(r->pos[b], r->pos[a]), fallback);
}

/* Leftward body axis at the shoulders (hinge 0, 1) or hips (hinge 2, 3). */
static V body_left(const struct zrg_ragdoll *r, int hinge)
{
    int left = hinge < 2 ? ZRG_L_UPPER_ARM : ZRG_L_THIGH;
    int right = hinge < 2 ? ZRG_R_UPPER_ARM : ZRG_R_THIGH;
    return segment(r, right, left, (V){1, 0, 0});
}

/* Carry each hinge axis with its upper segment, drifting toward the body
 * axis so that whole-body yaw is followed. */
void zrg_update_axes(struct zrg_ragdoll *r)
{
    for (int i = 0; i < ZRG_HINGE_COUNT; ++i) {
        const struct zrg_hinge *h = &zrg_hinges[i];
        V upper = segment(r, h->root, h->mid, (V){0, -1, 0});
        V carried = v_reject(r->hinge_axis[i], upper);
        V body = v_reject(body_left(r, i), upper);
        V axis = v_add(v_unit(carried, v_perpendicular(upper)),
                       v_mul(body, 0.02));
        r->hinge_axis[i] = v_unit(axis, v_perpendicular(upper));
    }
}

static void limit_hinge(struct zrg_ragdoll *r, int i)
{
    const struct zrg_hinge *h = &zrg_hinges[i];
    V upper = segment(r, h->root, h->mid, (V){0, -1, 0});
    V lower = segment(r, h->mid, h->end, upper);
    V axis = v_unit(v_reject(r->hinge_axis[i], upper), v_perpendicular(upper));
    V fold = v_mul(v_cross(axis, upper), h->flex_sign);
    double flex = atan2(v_dot(lower, fold), v_dot(lower, upper));
    /* Past a quarter turn the wrong way means the joint wrapped around. */
    if (flex < -1.5707963267948966 || flex > h->max_flex)
        flex = h->max_flex;
    else if (flex < 0)
        flex = 0;
    V want = v_add(v_mul(upper, cos(flex)), v_mul(fold, sin(flex)));
    zrg_aim(r, h->mid, h->end, v_unit(want, upper), 1.0);
}

static void limit_swing(struct zrg_ragdoll *r, int a, int b, V axis,
                        double max_angle)
{
    V dir = segment(r, a, b, axis);
    zrg_aim(r, a, b, v_clamp_cone(dir, axis, max_angle), 1.0);
}

/* Shoulder line may twist at most 0.7 rad against the hip line. */
static void limit_twist(struct zrg_ragdoll *r)
{
    V up = segment(r, ZRG_PELVIS, ZRG_CHEST, (V){0, 1, 0});
    V hips = v_unit(v_reject(body_left(r, 2), up), v_perpendicular(up));
    V line = v_sub(r->pos[ZRG_L_UPPER_ARM], r->pos[ZRG_R_UPPER_ARM]);
    V flat = v_reject(line, up);
    V want = v_clamp_cone(v_unit(flat, hips), hips, 0.7);
    V turned = v_add(v_mul(want, v_len(flat)), v_sub(line, flat));
    zrg_aim(r, ZRG_R_UPPER_ARM, ZRG_L_UPPER_ARM, v_unit(turned, hips), 1.0);
}

void zrg_solve_limits(struct zrg_ragdoll *r)
{
    V low = segment(r, ZRG_PELVIS, ZRG_SPINE, (V){0, 1, 0});
    limit_swing(r, ZRG_SPINE, ZRG_CHEST, low, 0.55);
    V mid = segment(r, ZRG_SPINE, ZRG_CHEST, low);
    limit_swing(r, ZRG_CHEST, ZRG_HEAD, mid, 0.8);
    V down = v_mul(segment(r, ZRG_PELVIS, ZRG_CHEST, (V){0, 1, 0}), -1);
    limit_swing(r, ZRG_L_UPPER_ARM, ZRG_L_FOREARM, down, 2.6);
    limit_swing(r, ZRG_R_UPPER_ARM, ZRG_R_FOREARM, down, 2.6);
    limit_swing(r, ZRG_L_THIGH, ZRG_L_SHIN, down, 1.9);
    limit_swing(r, ZRG_R_THIGH, ZRG_R_SHIN, down, 1.9);
    limit_twist(r);
    for (int i = 0; i < ZRG_HINGE_COUNT; ++i)
        limit_hinge(r, i);
}

/* Rotation about +Y taking the rest pose's +X onto the hips' heading. */
static V yawed(const struct zrg_ragdoll *r, V rest_dir)
{
    V left = body_left(r, 2);
    left = v_unit((V){left.x, 0, left.z}, (V){1, 0, 0});
    return (V){left.x * rest_dir.x - left.z * rest_dir.z, rest_dir.y,
               left.z * rest_dir.x + left.x * rest_dir.z};
}

/* Proportional term: turn every bone toward its upright direction. Equal
 * and opposite corrections make this a torque with no net force. */
void zrg_solve_posture(struct zrg_ragdoll *r)
{
    if (r->active_strength <= 0)
        return;
    for (int i = 0; i < ZRG_BONE_COUNT; ++i) {
        int a = zrg_bones[i].parent, b = zrg_bones[i].child;
        V rest = v_unit(v_sub(r->rest[b], r->rest[a]), (V){0, 1, 0});
        zrg_aim(r, a, b, yawed(r, rest), 0.5 * r->active_strength);
    }
}

/* Derivative term: damp the relative velocity across every bone. */
void zrg_damp_posture(struct zrg_ragdoll *r, double h)
{
    double k = fmin(1.0, 40.0 * h * r->active_strength);
    for (int i = 0; i < ZRG_BONE_COUNT; ++i) {
        int a = zrg_bones[i].parent, b = zrg_bones[i].child;
        double wa = r->inv_mass[a], wb = r->inv_mass[b];
        if (wa + wb <= 0)
            continue;
        V fix = v_mul(v_sub(r->vel[b], r->vel[a]), k / (wa + wb));
        r->vel[a] = v_add(r->vel[a], v_mul(fix, wa));
        r->vel[b] = v_sub(r->vel[b], v_mul(fix, wb));
    }
}
