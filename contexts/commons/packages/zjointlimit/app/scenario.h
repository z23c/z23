/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZJL_SCENARIO_H
#define ZJL_SCENARIO_H

#include "zjointlimit/zjointlimit.h"

#include <math.h>

enum { RIG_BONES = 17, RIG_MOVABLE = 15, RIG_FRAMES = 200 };

typedef struct {
    uint64_t digest;
    double violation, delta, energy;
} rig_result;

static zdq_quat axis_angle(double x, double y, double z, double angle)
{
    double s = sin(angle / 2.0) / hypot(hypot(x, y), z);
    return (zdq_quat){cos(angle / 2.0), x*s, y*s, z*s};
}

static zanim_quat anim_quat(zdq_quat q)
{
    return (zanim_quat){(float)q.x, (float)q.y, (float)q.z, (float)q.w};
}

static zdq_quat wide_quat(zanim_quat q)
{
    return (zdq_quat){q.w, q.x, q.y, q.z};
}

static bool make_rig(zanim_bone *bones, zjl_limit *limits)
{
    static const zjl_anatomy anatomy[RIG_BONES] = {
        ZJL_PELVIS, ZJL_LUMBAR, ZJL_THORACIC, ZJL_THORACIC, ZJL_NECK,
        ZJL_SHOULDER, ZJL_ELBOW, ZJL_WRIST, ZJL_SHOULDER, ZJL_ELBOW, ZJL_WRIST,
        ZJL_HIP, ZJL_KNEE, ZJL_ANKLE, ZJL_HIP, ZJL_KNEE, ZJL_ANKLE
    };
    static const int parents[RIG_BONES] = {
        -1, 0, 1, 2, 3, 3, 5, 6, 3, 8, 9, 0, 11, 12, 0, 14, 15
    };
    unsigned movable = 0;
    for (unsigned i = 0; i < RIG_BONES; ++i) {
        if (zjl_preset(anatomy[i], &limits[i]) != ZCONTRACT_OK) return false;
        if (i == 0 || i == 2) limits[i].kind = ZJL_LOCKED;
        if (limits[i].kind != ZJL_LOCKED) ++movable;
        bones[i] = (zanim_bone){parents[i], {
            {0, 0, 0.25f}, anim_quat(axis_angle(1, 2, 3, 0.03*i)), {1, 1, 1}
        }};
    }
    return movable == RIG_MOVABLE;
}

static void perturb(zanim_trs *pose, const zanim_bone *bones, unsigned sample)
{
    for (unsigned i = 0; i < RIG_BONES; ++i) {
        unsigned k = sample * 23u + i * 37u;
        double x = (int)(k % 19u) - 9, y = (int)(k % 23u) - 11;
        double z = (int)(k % 29u) - 14;
        double angle = ((int)(k % 131u) - 65) * (ZJL_PI / 65.0);
        pose[i] = bones[i].bind;
        pose[i].r = anim_quat(axis_angle(x, y, z + 0.25, angle));
    }
}

/* A constrained parent's rotation feeds the child's next proposal. */
static enum zcontract_err couple(void *context, const zanim_bone *bones,
    zanim_trs *pose, uint32_t count, unsigned pass)
{
    unsigned *calls = context;
    ++*calls;
    for (uint32_t i = count; i-- > 1;) {
        zanim_quat parent = pose[bones[i].parent_idx].r;
        zdq_quat q = wide_quat(pose[i].r);
        double half = 0.7 * parent.y / pass;
        double c = cos(half), s = sin(half);
        pose[i].r = anim_quat((zdq_quat){
            c*q.w - s*q.z, c*q.x - s*q.y, c*q.y + s*q.x, c*q.z + s*q.w
        });
    }
    return ZCONTRACT_OK;
}

static bool digest_pose(struct zcontract_digest *digest, const zanim_bone *bones,
                        const zjl_limit *limits, const zanim_trs *pose)
{
    for (unsigned i = 0; i < RIG_BONES; ++i) {
        zdq_quat q = wide_quat(pose[i].r);
        double norm = hypot(hypot(q.w, q.x), hypot(q.y, q.z)), violation;
        if (fabs(norm - 1.0) >= 1e-6) return false;
        if (zjl_measure_violation(&limits[i], wide_quat(bones[i].bind.r), q,
                                  &violation) != ZCONTRACT_OK || violation > 1e-5)
            return false;
        const double xyzw[] = {q.x, q.y, q.z, q.w};
        for (unsigned j = 0; j < 4; ++j) {
            uint32_t value = (uint32_t)lround(10000.0 * xyzw[j]);
            uint8_t bytes[] = {(uint8_t)value, (uint8_t)(value >> 8),
                               (uint8_t)(value >> 16), (uint8_t)(value >> 24)};
            if (zcontract_digest_update(digest, bytes, sizeof bytes) != ZCONTRACT_OK)
                return false;
        }
    }
    return true;
}

static bool run_rig(rig_result *out)
{
    zanim_bone bones[RIG_BONES];
    zjl_limit limits[RIG_BONES];
    zanim_trs pose[RIG_BONES], scratch[RIG_BONES];
    struct zcontract_digest digest;
    zcontract_digest_init(&digest);
    if (!make_rig(bones, limits)) return false;
    *out = (rig_result){0};
    for (unsigned i = 0; i < RIG_FRAMES; ++i) {
        zjl_pose_report report;
        unsigned calls = 0;
        perturb(pose, bones, i);
        if (zjl_project_pose(bones, limits, pose, RIG_BONES, scratch, RIG_BONES,
                             3, couple, &calls, &report) != ZCONTRACT_OK)
            return false;
        if (report.passes != 3 || calls != 2 || report.max_violation_rad > 1e-5)
            return false;
        if (!digest_pose(&digest, bones, limits, pose)) return false;
        out->violation = fmax(out->violation, report.max_violation_rad);
        out->delta = fmax(out->delta, report.max_delta_rad);
        out->energy += report.sum_squared_delta_rad2;
    }
    out->digest = zcontract_digest_finish(&digest);
    return true;
}

#endif
