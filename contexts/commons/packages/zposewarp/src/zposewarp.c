/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "warp_internal.h"
#include "zposeblend/zposeblend.h"
#include <string.h>

static const zanim_quat identity = {.w = 1};

static double norm2(zanim_quat q)
{
    pw_vec v = {q.x, q.y, q.z};
    return pw_dot(v, v) + (double)q.w*q.w;
}

bool pw_unit(zanim_quat q)
{
    return fabs(norm2(q)-1) < 1e-5;
}

static zanim_quat unit(pw_vec v, double w)
{
    double inv = 1/sqrt(pw_dot(v, v) + w*w);
    return (zanim_quat){(float)(v.x*inv), (float)(v.y*inv),
                        (float)(v.z*inv), (float)(w*inv)};
}

zanim_quat pw_inv(zanim_quat q)
{
    return (zanim_quat){-q.x, -q.y, -q.z, q.w};
}

zanim_quat pw_mul(zanim_quat a, zanim_quat b)
{
    pw_vec x = {a.x, a.y, a.z}, y = {b.x, b.y, b.z};
    pw_vec v = pw_add(pw_cross(x, y), pw_add(pw_scale(x, b.w), pw_scale(y, a.w)));
    return unit(v, (double)a.w*b.w - pw_dot(x, y));
}

pw_vec pw_rotate(zanim_quat q, pw_vec v)
{
    pw_vec axis = {q.x, q.y, q.z};
    pw_vec t = pw_scale(pw_cross(axis, v), 2/norm2(q));
    return pw_add(v, pw_add(pw_scale(t, q.w), pw_cross(axis, t)));
}

zanim_quat pw_yaw(double angle)
{
    return (zanim_quat){0, (float)sin(angle*.5), 0, (float)cos(angle*.5)};
}

zanim_quat pw_blend(zanim_quat a, zanim_quat b, double weight)
{
    zp_joint from = {.rotation = {a.x, a.y, a.z, a.w}};
    zp_joint to = {.rotation = {b.x, b.y, b.z, b.w}};
    zp_joint out;
    if (!zp_pose(&from, &to, 1, ZP_SLERP, weight, NULL, &out, 1))
        return (zanim_quat){0};
    return unit((pw_vec){out.rotation.x, out.rotation.y, out.rotation.z},
                out.rotation.w);
}

zanim_quat pw_swing(pw_vec from, pw_vec to)
{
    pw_vec a = pw_scale(from, 1/pw_len(from)), b = pw_scale(to, 1/pw_len(to));
    pw_vec axis = pw_cross(a, b);
    double d = pw_dot(a, b), n = pw_len(axis);
    if (d < 0 && n < 1e-12) {
        pw_vec ref = fabs(a.y) < .9 ? (pw_vec){0,1,0} : (pw_vec){0,0,1};
        return unit(pw_cross(a, ref), 0);
    }
    if (n == 0)
        return identity;
    double half = .5*atan2(n, d);
    return unit(pw_scale(axis, sin(half)/n), cos(half));
}

static bool rigid(zanim_trs t)
{
    return t.s.x == 1 && t.s.y == 1 && t.s.z == 1 &&
        pw_finite(pw_from(t.t)) && pw_unit(t.r);
}

bool pw_eval(pw_frame *f)
{
    return zanim_eval_world_poses(f->rig.bones, f->local, f->rig.count, f->world) == 0;
}

bool pw_begin(pw_frame *f, zpw_rig rig)
{
    if (!rig.local || !rig.bones || !rig.count || rig.count > ZSK_MAX_BONES)
        return false;
    f->rig = rig;
    for (uint32_t i = 0; i < rig.count; ++i) {
        if (!rigid(rig.local[i]))
            return false;
        f->local[i] = rig.local[i];
    }
    return pw_eval(f);
}

zpw_status pw_commit(pw_frame *f, zpw_status status)
{
    for (uint32_t i = 0; i < f->rig.count; ++i) {
        if (!rigid(f->local[i]))
            return ZPW_INVALID;
    }
    if (!pw_eval(f))
        return ZPW_INVALID;
    memcpy(f->rig.local, f->local, f->rig.count*sizeof *f->local);
    return status;
}

bool pw_below(const pw_frame *f, uint32_t child, uint32_t ancestor)
{
    if (child >= f->rig.count || ancestor >= child)
        return false;
    int32_t parent = f->rig.bones[child].parent_idx;
    while (parent > (int32_t)ancestor)
        parent = f->rig.bones[parent].parent_idx;
    return parent == (int32_t)ancestor;
}

bool pw_leg_valid(const pw_frame *f, zpw_leg leg)
{
    return leg.hip < f->rig.count && leg.knee < f->rig.count && leg.ankle < f->rig.count &&
        f->rig.bones[leg.knee].parent_idx == (int32_t)leg.hip &&
        f->rig.bones[leg.ankle].parent_idx == (int32_t)leg.knee &&
        pw_len(pw_from(f->local[leg.knee].t)) > 1e-12 &&
        pw_len(pw_from(f->local[leg.ankle].t)) > 1e-12;
}

zanim_quat pw_parent(const pw_frame *f, uint32_t joint)
{
    int32_t index = f->rig.bones[joint].parent_idx;
    return index < 0 ? identity : f->world[index].r;
}

zanim_quat pw_aim(pw_frame *f, uint32_t joint, uint32_t child,
                  zanim_quat new_parent, pw_vec direction)
{
    zanim_quat carried = pw_mul(new_parent, f->local[joint].r);
    pw_vec from = pw_rotate(carried, pw_from(f->local[child].t));
    /* Minimum swing carries the sampled twist without adding axial roll. */
    zanim_quat solved = pw_mul(pw_swing(from, direction), carried);
    f->local[joint].r = pw_mul(pw_inv(new_parent), solved);
    return solved;
}

zpw_status zpw_skin_palette(zpw_rig rig, zsk_bone *out, size_t capacity)
{
    pw_frame f;
    zanim_dq skin[ZSK_MAX_BONES];
    zsk_bone result[ZSK_MAX_BONES];
    if (!out || capacity < rig.count || !pw_begin(&f, rig) ||
        zanim_fk(rig.bones, f.local, rig.count, f.world, skin))
        return ZPW_INVALID;
    for (uint32_t i = 0; i < rig.count; ++i) {
        zanim_trs t;
        if (zanim_dq_to_trs(skin[i], &t) || !rigid(t))
            return ZPW_INVALID;
        result[i] = (zsk_bone){{t.r.x, t.r.y, t.r.z, t.r.w}, {t.t.x, t.t.y, t.t.z}};
    }
    memcpy(out, result, rig.count*sizeof *out);
    return ZPW_OK;
}
