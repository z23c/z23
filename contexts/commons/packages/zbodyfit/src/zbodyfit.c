/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zbodyfit/zbodyfit.h"

#include <math.h>

static double distance(struct zavt_vec3 v)
{
    return hypot(hypot(v.x, v.y), v.z);
}

static struct zavt_vec3 difference(struct zavt_vec3 a, struct zavt_vec3 b)
{
    return (struct zavt_vec3){a.x - b.x, a.y - b.y, a.z - b.z};
}

static bool morph_weights(const zbf_params *p, double weights[ZBF_MORPH_COUNT])
{
    const double value[] = {
        p->height_m, p->weight_bmi_norm, p->muscularity, p->shoulder_ratio,
        p->hip_ratio, p->leg_ratio, p->arm_ratio, p->head_scale
    };
    const double minimum[] = {1.40, -1, 0, 0.8, 0.8, 0.42, 0.38, 0.85};
    const double maximum[] = {2.15, 1, 1, 1.25, 1.25, 0.54, 0.48, 1.15};
    for (size_t i = 0; i < ZBF_MORPH_COUNT; ++i) {
        if (!(value[i] >= minimum[i] && value[i] <= maximum[i]))
            return false;
        weights[i] = (value[i] - minimum[i]) / (maximum[i] - minimum[i]);
    }
    return true;
}

static bool measure_rig(const zbf_params *p, struct zavt_rig *rig)
{
    double head_fraction = 0.14 * p->head_scale;
    struct zavt_morph morph = {
        .height_m = p->height_m,
        .shoulder_ratio = p->shoulder_ratio,
        .torso_ratio = (1.0 - p->leg_ratio - head_fraction) / 0.36,
        .arm_ratio = p->arm_ratio / 0.38,
        .leg_ratio = p->leg_ratio / 0.50,
        .head_ratio = p->head_scale
    };
    if (!zavt_solve_rig(&morph, rig))
        return false;
    double leg = p->height_m * p->leg_ratio;
    rig->joint[ZAVT_PELVIS].y = leg;
    const unsigned hips[] = {ZAVT_L_HIP, ZAVT_R_HIP};
    for (size_t i = 0; i < sizeof hips / sizeof *hips; ++i) {
        unsigned hip = hips[i];
        double x = rig->joint[hip].x * p->hip_ratio;
        rig->joint[hip] = (struct zavt_vec3){x, leg, 0};
        rig->joint[hip + 1] = (struct zavt_vec3){x, leg * 0.5, 0};
        rig->joint[hip + 2] = (struct zavt_vec3){x, 0, 0};
    }
    return true;
}

static zbf_joint make_joint(unsigned i, const struct zavt_rig *rig,
                            const struct zavt_rig *reference)
{
    int parent = zavt_joint_parent(i);
    struct zavt_vec3 local = rig->joint[i];
    struct zavt_vec3 neutral = reference->joint[i];
    if (parent >= 0) {
        local = difference(local, rig->joint[parent]);
        neutral = difference(neutral, reference->joint[parent]);
    }
    double length = distance(local);
    return (zbf_joint){
        .parent = parent,
        .local = {.pos = local, .rot = {.w = 1.0}, .scale = 1.0},
        .rest = rig->joint[i],
        .length_m = length,
        .length_scale = length / distance(neutral)
    };
}

enum zcontract_err zbf_solve_skeleton(const zbf_params *params, zbf_skeleton *out)
{
    if (!params || !out)
        return ZCONTRACT_INVALID_ARG;
    zbf_skeleton solved;
    if (!morph_weights(params, solved.morph_weights))
        return ZCONTRACT_OUT_OF_RANGE;

    const zbf_params reference = {1.75, 0.0, 0.5, 1.0, 1.0, 0.50, 0.38, 1.0};
    struct zavt_rig rig, neutral;
    if (!measure_rig(params, &rig) || !measure_rig(&reference, &neutral))
        return ZCONTRACT_OUT_OF_RANGE;
    for (unsigned i = 0; i < ZAVT_JOINT_COUNT; ++i)
        solved.joints[i] = make_joint(i, &rig, &neutral);

    double height = params->height_m;
    double bmi = 22.0 + 7.0 * params->weight_bmi_norm + 3.0 * params->muscularity;
    double padding = 0.018 + 0.025 * solved.morph_weights[ZBF_BMI]
                     + 0.012 * params->muscularity;
    double half_width = fmax(rig.joint[ZAVT_L_SHOULDER].x, rig.joint[ZAVT_L_HIP].x);
    solved.crown_y = rig.crown_y;
    solved.mass_kg = bmi * height * height;
    solved.capsule = (zbf_capsule){half_width + height * padding, height};
    *out = solved;
    return ZCONTRACT_OK;
}
