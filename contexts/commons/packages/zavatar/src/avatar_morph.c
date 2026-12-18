/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
/* Proportion morph sliders to a 15-joint T-pose bind rig. */
#include "zavt_internal.h"

#include <string.h>

#if defined(__clang__)
#pragma STDC FP_CONTRACT OFF /* bit-exact rigs across optimizers */
#endif

/* Reference fractions of total height. */
#define LEG_FRACTION 0.50
#define TORSO_FRACTION 0.36
#define HEAD_FRACTION 0.14
#define SHOULDER_HALF_WIDTH 0.129
#define HIP_HALF_WIDTH 0.055
#define ARM_LENGTH 0.38
#define UPPER_ARM_SHARE 0.55
#define CHEST_SHARE 0.65
#define SHOULDER_SHARE 0.90

struct body {
    double leg;
    double torso;
    double shoulder_x;
    double shoulder_y;
    double hip_x;
    double arm;
};

int zavt_joint_parent(uint32_t joint)
{
    static const int parent[ZAVT_JOINT_COUNT] = {
        -1, ZAVT_PELVIS, ZAVT_CHEST,
        ZAVT_CHEST, ZAVT_L_SHOULDER, ZAVT_L_ELBOW,
        ZAVT_CHEST, ZAVT_R_SHOULDER, ZAVT_R_ELBOW,
        ZAVT_PELVIS, ZAVT_L_HIP, ZAVT_L_KNEE,
        ZAVT_PELVIS, ZAVT_R_HIP, ZAVT_R_KNEE
    };
    return joint < ZAVT_JOINT_COUNT ? parent[joint] : -2;
}

static bool ratio_ok(double ratio)
{
    return zavt_in_range(ratio, ZAVT_MIN_RATIO, ZAVT_MAX_RATIO);
}

bool zavt_morph_validate(const struct zavt_morph *morph)
{
    return morph
           && zavt_in_range(morph->height_m, ZAVT_MIN_HEIGHT_M,
                            ZAVT_MAX_HEIGHT_M)
           && ratio_ok(morph->shoulder_ratio) && ratio_ok(morph->torso_ratio)
           && ratio_ok(morph->arm_ratio) && ratio_ok(morph->leg_ratio)
           && ratio_ok(morph->head_ratio);
}

/* Vertical segments are normalized so that they always sum to height_m. */
static struct body measure(const struct zavt_morph *m)
{
    double leg = LEG_FRACTION * m->leg_ratio;
    double torso = TORSO_FRACTION * m->torso_ratio;
    double sum = leg + torso + HEAD_FRACTION * m->head_ratio;
    struct body b;
    b.leg = m->height_m * (leg / sum);
    b.torso = m->height_m * (torso / sum);
    b.shoulder_x = m->height_m * SHOULDER_HALF_WIDTH * m->shoulder_ratio;
    b.shoulder_y = b.leg + b.torso * SHOULDER_SHARE;
    b.hip_x = m->height_m * HIP_HALF_WIDTH;
    b.arm = m->height_m * ARM_LENGTH * m->arm_ratio;
    return b;
}

static void place(struct zavt_rig *rig, uint32_t joint, double x, double y)
{
    rig->joint[joint].x = x;
    rig->joint[joint].y = y;
    rig->joint[joint].z = 0.0;
}

/* side is +1 for the left limbs and -1 for the right. */
static void place_side(struct zavt_rig *rig, const struct body *b,
                       uint32_t shoulder, uint32_t hip, double side)
{
    place(rig, shoulder, side * b->shoulder_x, b->shoulder_y);
    place(rig, shoulder + 1, side * (b->shoulder_x + b->arm * UPPER_ARM_SHARE),
          b->shoulder_y);
    place(rig, shoulder + 2, side * (b->shoulder_x + b->arm), b->shoulder_y);
    place(rig, hip, side * b->hip_x, b->leg);
    place(rig, hip + 1, side * b->hip_x, b->leg * 0.5);
    place(rig, hip + 2, side * b->hip_x, 0.0);
}

static void scale_bones(struct zavt_rig *rig, const struct zavt_morph *m,
                        const struct body *b)
{
    double leg = b->leg / (m->height_m * LEG_FRACTION);
    double torso = b->torso / (m->height_m * TORSO_FRACTION);
    /* The HEAD segment is chest to head, a fixed share of the torso. */
    const double scale[ZAVT_JOINT_COUNT] = {
        leg, torso, torso,
        m->shoulder_ratio, m->arm_ratio, m->arm_ratio,
        m->shoulder_ratio, m->arm_ratio, m->arm_ratio,
        1.0, leg, leg,
        1.0, leg, leg
    };
    memcpy(rig->bone_scale, scale, sizeof scale);
}

bool zavt_solve_rig(const struct zavt_morph *morph, struct zavt_rig *rig)
{
    struct body b;
    if (!rig || zavt_overlaps(morph, sizeof *morph, rig, sizeof *rig))
        return false;
    if (!zavt_morph_validate(morph)) {
        memset(rig, 0, sizeof *rig);
        return false;
    }
    b = measure(morph);
    place(rig, ZAVT_PELVIS, 0.0, b.leg);
    place(rig, ZAVT_CHEST, 0.0, b.leg + b.torso * CHEST_SHARE);
    place(rig, ZAVT_HEAD, 0.0, b.leg + b.torso);
    place_side(rig, &b, ZAVT_L_SHOULDER, ZAVT_L_HIP, 1.0);
    place_side(rig, &b, ZAVT_R_SHOULDER, ZAVT_R_HIP, -1.0);
    scale_bones(rig, morph, &b);
    rig->crown_y = morph->height_m;
    return true;
}
