/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "joint_internal.h"

#include <math.h>

static bool finite_vec(zanim_vec3 v)
{
    return isfinite(v.x) && isfinite(v.y) && isfinite(v.z);
}

static bool disjoint(const zanim_bone *bones, const zjl_limit *limits,
                     const zanim_trs *local, const zanim_trs *scratch,
                     uint32_t count, const zjl_pose_report *out)
{
    const void *buf[] = {bones, limits, local, scratch, out};
    size_t n[] = {count * sizeof *bones, count * sizeof *limits,
                  count * sizeof *local, count * sizeof *scratch, sizeof *out};
    for (size_t i = 0; i < sizeof n / sizeof n[0]; ++i)
        for (size_t j = i + 1; j < sizeof n / sizeof n[0]; ++j)
            if (zjl_overlap(buf[i], n[i], buf[j], n[j])) return false;
    return true;
}

static enum zcontract_err validate_pose(const zanim_bone *bones,
    const zjl_limit *limits, const zanim_trs *local, uint32_t count)
{
    for (uint32_t i = 0; i < count; ++i) {
        if (bones[i].parent_idx < -1 || bones[i].parent_idx >= (int32_t)i)
            return ZCONTRACT_OUT_OF_RANGE;
        if (!finite_vec(local[i].t) || !finite_vec(local[i].s) ||
            !finite_vec(bones[i].bind.t) || !finite_vec(bones[i].bind.s))
            return ZCONTRACT_INVALID_ARG;
        zdq_quat rest = zjl_from_anim(bones[i].bind.r), q = zjl_from_anim(local[i].r);
        zjl_frame frame;
        enum zcontract_err err = zjl_input(&limits[i], &rest, &q, &frame);
        if (err != ZCONTRACT_OK) return err;
    }
    return ZCONTRACT_OK;
}

static zanim_quat to_anim(zdq_quat q)
{
    return (zanim_quat){(float)q.x, (float)q.y, (float)q.z, (float)q.w};
}

static double rounded_error(const zjl_limit *limit, zjl_frame frame,
                            zdq_quat rest, zanim_quat rounded)
{
    zdq_quat q = zjl_from_anim(rounded);
    zjl_unit_quat(q, &q);
    return zjl_distance(q, zjl_project(limit, frame, rest, q));
}

static enum zcontract_err project_pass(const zanim_bone *bones,
    const zjl_limit *limits, zanim_trs *pose, uint32_t count, zjl_pose_report *r)
{
    r->max_violation_rad = 0.0;
    for (uint32_t i = 0; i < count; ++i) {
        zdq_quat rest = zjl_from_anim(bones[i].bind.r), q = zjl_from_anim(pose[i].r);
        zjl_frame frame;
        enum zcontract_err err = zjl_input(&limits[i], &rest, &q, &frame);
        if (err != ZCONTRACT_OK) return err;
        zdq_quat projected = zjl_project(&limits[i], frame, rest, q);
        if (r->passes == 0)
            r->max_input_violation_rad = fmax(r->max_input_violation_rad,
                                              zjl_distance(q, projected));
        zanim_quat rounded = to_anim(projected);
        double error = rounded_error(&limits[i], frame, rest, rounded);
        /* Near a half turn, float packing can erase the recovered twist.
         * Pull swing inward only as far as needed for a feasible encoding. */
        for (double inset = 1e-6; error > 1e-5 && inset <= 1.0; inset *= 10.0) {
            rounded = to_anim(zjl_project_capped(&limits[i], frame, rest, q, ZJL_PI - inset));
            error = rounded_error(&limits[i], frame, rest, rounded);
        }
        if (error > 1e-5) return ZCONTRACT_OUT_OF_RANGE;
        pose[i].r = rounded;
        r->max_violation_rad = fmax(r->max_violation_rad, error);
    }
    ++r->passes;
    return ZCONTRACT_OK;
}

static void commit_pose(zanim_trs *local, const zanim_trs *scratch,
                        uint32_t count, zjl_pose_report *r)
{
    for (uint32_t i = 0; i < count; ++i) {
        zdq_quat q = zjl_from_anim(local[i].r), result = zjl_from_anim(scratch[i].r);
        zjl_unit_quat(q, &q);
        zjl_unit_quat(result, &result);
        double delta = zjl_distance(q, result);
        r->max_delta_rad = fmax(r->max_delta_rad, delta);
        r->sum_squared_delta_rad2 += delta * delta;
        local[i].r = to_anim(zjl_align(zjl_from_anim(scratch[i].r), q));
    }
}

static enum zcontract_err pose_buffers(const zanim_bone *bones,
    const zjl_limit *limits, const zanim_trs *local, uint32_t count,
    const zanim_trs *scratch, uint32_t capacity, unsigned passes,
    const zjl_pose_report *out)
{
    if (!bones || !limits || !local || !scratch || !out) return ZCONTRACT_INVALID_ARG;
    if (count == 0 || count > ZJL_MAX_JOINTS || passes == 0 || passes > ZJL_MAX_PASSES)
        return ZCONTRACT_OUT_OF_RANGE;
    if (count > capacity) return ZCONTRACT_CAPACITY;
    if (!disjoint(bones, limits, local, scratch, count, out)) return ZCONTRACT_INVALID_ARG;
    return validate_pose(bones, limits, local, count);
}

enum zcontract_err zjl_project_pose(const zanim_bone *bones,
    const zjl_limit *limits, zanim_trs *local, uint32_t count,
    zanim_trs *scratch, uint32_t capacity, unsigned passes,
    zjl_pose_update update, void *context, zjl_pose_report *out)
{
    enum zcontract_err err = pose_buffers(bones, limits, local, count,
                                         scratch, capacity, passes, out);
    if (err != ZCONTRACT_OK) return err;
    for (uint32_t i = 0; i < count; ++i) scratch[i] = local[i];
    zjl_pose_report report = {0};
    unsigned total = update ? passes : 1;
    for (unsigned pass = 0; pass < total; ++pass) {
        err = project_pass(bones, limits, scratch, count, &report);
        if (err != ZCONTRACT_OK) return err;
        if (pass + 1 < total) {
            err = update(context, bones, scratch, count, pass + 1);
            if (err != ZCONTRACT_OK) return err;
        }
    }
    commit_pose(local, scratch, count, &report);
    *out = report;
    return ZCONTRACT_OK;
}
