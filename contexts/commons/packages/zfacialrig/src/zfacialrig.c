/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zfacialrig/zfacialrig.h"

#include <math.h>

size_t zfr_channel(size_t shape, enum zfr_side side)
{
    return shape * ZFR_SIDE_COUNT + (size_t)side;
}

static bool unit(double value)
{
    return value >= 0.0 && value <= 1.0;
}

static double clamp_unit(double value)
{
    return fmax(0.0, fmin(1.0, value));
}

static void set_bilateral(zfr_layer *layer, enum zfr_au au, double value)
{
    layer->target[au][ZFR_LEFT] = layer->target[au][ZFR_RIGHT] = value;
}

enum zcontract_err zfr_emotion(zfr_layer *layer, enum zfac_emotion emotion)
{
    if (!layer)
        return ZCONTRACT_INVALID_ARG;
    if ((unsigned)emotion > ZFAC_SPEAKING)
        return ZCONTRACT_OUT_OF_RANGE;

    static const struct {
        enum zfr_au au;
        enum zfac_au left, right;
    } map[] = {
        {ZFR_BROW_INNER_RAISE, ZFAC_INNER_RAISE, ZFAC_INNER_RAISE},
        {ZFR_BROW_OUTER_RAISE, ZFAC_OUTER_RAISE, ZFAC_OUTER_RAISE},
        {ZFR_BROW_FURROW, ZFAC_FURROW, ZFAC_FURROW},
        {ZFR_EYE_WIDE, ZFAC_LID_RAISE, ZFAC_LID_RAISE},
        {ZFR_EYE_SQUINT, ZFAC_SQUINT_L, ZFAC_SQUINT_R},
        {ZFR_CHEEK_RAISE, ZFAC_CHEEK_RAISE_L, ZFAC_CHEEK_RAISE_R},
        {ZFR_SMILE, ZFAC_SMILE_L, ZFAC_SMILE_R},
        {ZFR_LIP_PRESS, ZFAC_LIP_PRESS, ZFAC_LIP_PRESS},
        {ZFR_CHIN_RAISE, ZFAC_CHIN_RAISE, ZFAC_CHIN_RAISE},
        {ZFR_LIPS_PART, ZFAC_LIPS_PART, ZFAC_LIPS_PART},
        {ZFR_JAW_OPEN, ZFAC_JAW_OPEN, ZFAC_JAW_OPEN},
    };
    zfac_pose pose = zfac_preset(emotion);
    *layer = (zfr_layer){.weight = 1.0};
    for (size_t i = 0; i < sizeof map / sizeof map[0]; ++i) {
        layer->target[map[i].au][ZFR_LEFT] = pose.w[map[i].left];
        layer->target[map[i].au][ZFR_RIGHT] = pose.w[map[i].right];
    }
    return ZCONTRACT_OK;
}

enum zcontract_err zfr_visemes(zfr_layer *layer, const zfac_speech *speech)
{
    if (!layer || !speech)
        return ZCONTRACT_INVALID_ARG;
    const double *w = speech->w;
    for (size_t i = 0; i < ZFAC_VISEME_COUNT; ++i)
        if (!unit(w[i]))
            return ZCONTRACT_OUT_OF_RANGE;

    *layer = (zfr_layer){.weight = 1.0};
    set_bilateral(layer, ZFR_JAW_OPEN, clamp_unit(0.85 * w[ZFAC_AA] + 0.35 * w[ZFAC_OO] +
                                                0.24 * w[ZFAC_EE] + 0.22 * w[ZFAC_TH]));
    set_bilateral(layer, ZFR_LIPS_PART, clamp_unit(0.7 * w[ZFAC_AA] + 0.35 * w[ZFAC_EE] +
                                                 0.25 * w[ZFAC_SS]));
    set_bilateral(layer, ZFR_LIP_STRETCH, clamp_unit(0.8 * w[ZFAC_EE] + 0.5 * w[ZFAC_SS]));
    set_bilateral(layer, ZFR_LIP_FUNNEL, w[ZFAC_OO]);
    set_bilateral(layer, ZFR_LIP_PUCKER, 0.65 * w[ZFAC_OO]);
    set_bilateral(layer, ZFR_LIP_PRESS, w[ZFAC_MBP]);
    set_bilateral(layer, ZFR_LIP_SEAL, w[ZFAC_MBP]);
    set_bilateral(layer, ZFR_LIP_BITE, w[ZFAC_FV]);
    set_bilateral(layer, ZFR_TONGUE_OUT, 0.45 * w[ZFAC_TH]);
    set_bilateral(layer, ZFR_TONGUE_TIP, clamp_unit(w[ZFAC_TH] + 0.25 * w[ZFAC_SS]));
    return ZCONTRACT_OK;
}

static bool valid_layer(const zfr_layer *layer)
{
    if (!unit(layer->weight))
        return false;
    for (size_t au = 0; au < ZFR_AU_COUNT; ++au)
        for (size_t side = 0; side < ZFR_SIDE_COUNT; ++side)
            if (!unit(layer->target[au][side]))
                return false;
    return true;
}

static bool valid_controls(const zfr_controls *controls)
{
    for (size_t side = 0; side < ZFR_SIDE_COUNT; ++side)
        if (!isfinite(controls->gaze_pitch[side]) || !isfinite(controls->gaze_yaw[side]))
            return false;
    for (size_t layer = 0; layer < ZFR_LAYER_COUNT; ++layer)
        if (!valid_layer(&controls->layer[layer]))
            return false;
    return true;
}

static bool valid_rig(const zfr_rig *rig)
{
    for (size_t au = 0; au < ZFR_AU_COUNT; ++au)
        for (size_t side = 0; side < ZFR_SIDE_COUNT; ++side)
            if (!unit(rig->value[au][side]) || !isfinite(rig->velocity[au][side]))
                return false;
    return true;
}

static double gaze_target(const zfr_controls *controls, enum zfr_au au, size_t side)
{
    switch (au) {
    case ZFR_EYE_LOOK_UP:    return clamp_unit(controls->gaze_pitch[side] / 25.0);
    case ZFR_EYE_LOOK_DOWN:  return clamp_unit(-controls->gaze_pitch[side] / 25.0);
    case ZFR_EYE_LOOK_LEFT:  return clamp_unit(-controls->gaze_yaw[side] / 35.0);
    case ZFR_EYE_LOOK_RIGHT: return clamp_unit(controls->gaze_yaw[side] / 35.0);
    default:                return 0.0;
    }
}

static double layered_target(const zfr_controls *controls, enum zfr_au au, size_t side)
{
    double sum = 0.0;
    for (size_t i = ZFR_BASE_EMOTION; i < ZFR_MICRO_OVERRIDE; ++i) {
        const zfr_layer *layer = &controls->layer[i];
        double target = layer->target[au][side];
        if (i == ZFR_GAZE_BLINK)
            target = clamp_unit(target + gaze_target(controls, au, side));
        sum += layer->weight * target;
    }

    const zfr_layer *micro = &controls->layer[ZFR_MICRO_OVERRIDE];
    const double target = micro->target[au][side];
    if (micro->override[au][side])
        return (1.0 - micro->weight) * clamp_unit(sum) + micro->weight * target;
    return clamp_unit(sum + micro->weight * target);
}

static double time_constant(enum zfr_au au, bool attack)
{
    enum { EXPRESSION, SPEECH, GAZE, BLINK };
    static const unsigned char profile[ZFR_AU_COUNT] = {
        [ZFR_BLINK] = BLINK,
        [ZFR_JAW_OPEN] = SPEECH, [ZFR_LIPS_PART] = SPEECH,
        [ZFR_LIP_PRESS] = SPEECH, [ZFR_LIP_SEAL] = SPEECH,
        [ZFR_LIP_FUNNEL] = SPEECH, [ZFR_LIP_PUCKER] = SPEECH,
        [ZFR_LIP_STRETCH] = SPEECH, [ZFR_LIP_BITE] = SPEECH,
        [ZFR_TONGUE_OUT] = SPEECH, [ZFR_TONGUE_TIP] = SPEECH,
        [ZFR_EYE_LOOK_UP] = GAZE, [ZFR_EYE_LOOK_DOWN] = GAZE,
        [ZFR_EYE_LOOK_LEFT] = GAZE, [ZFR_EYE_LOOK_RIGHT] = GAZE,
    };
    static const double attack_tau[] = {[EXPRESSION] = 0.18, [SPEECH] = 0.08,
                                        [GAZE] = 0.09, [BLINK] = 0.06};
    static const double release_tau[] = {[EXPRESSION] = 0.18, [SPEECH] = 0.12,
                                         [GAZE] = 0.09, [BLINK] = 0.12};
    return attack ? attack_tau[profile[au]] : release_tau[profile[au]];
}

static void advance(zfr_rig *rig, const zfr_controls *controls, double dt)
{
    for (size_t au = 0; au < ZFR_AU_COUNT; ++au) {
        for (size_t side = 0; side < ZFR_SIDE_COUNT; ++side) {
            double target = layered_target(controls, (enum zfr_au)au, side);
            double start = rig->value[au][side];
            double tau = time_constant((enum zfr_au)au, target > start);
            double alpha = -expm1(-fmin(dt, 40.0 * tau) / tau);
            double value = clamp_unit(start + (target - start) * alpha);
            /* Resolve the final nanounit of a held full blink. */
            if (au == ZFR_BLINK && target == 1.0 && value >= 1.0 - 1e-9 && value > start)
                value = 1.0;
            rig->value[au][side] = value;
            rig->velocity[au][side] = (target - value) / tau;
        }
    }
}

static zb_eye emit_side(const zfr_rig *rig, size_t side, double jaw_open,
                        zfr_joints *joints, double *weights)
{
    const double blink = rig->value[ZFR_BLINK][side];
    const double unsealed = 1.0 - jaw_open;
    const double pitch = rig->value[ZFR_EYE_LOOK_UP][side] - rig->value[ZFR_EYE_LOOK_DOWN][side];
    const double yaw = rig->value[ZFR_EYE_LOOK_RIGHT][side] - rig->value[ZFR_EYE_LOOK_LEFT][side];
    const double follow = pitch * (1.0 - blink);

    for (size_t au = 0; au < ZFR_AU_COUNT; ++au)
        weights[zfr_channel(au, side)] = rig->value[au][side];
    weights[zfr_channel(ZFR_EYE_WIDE, side)] *= 1.0 - blink;
    weights[zfr_channel(ZFR_LIP_PRESS, side)] *= unsealed;
    weights[zfr_channel(ZFR_LIP_SEAL, side)] *= unsealed;
    weights[zfr_channel(ZFR_JAW_SMILE_CORRECTIVE, side)] = jaw_open * rig->value[ZFR_SMILE][side];
    weights[zfr_channel(ZFR_UPPER_LID_UP, side)] = 0.28 * fmax(0.0, follow);
    weights[zfr_channel(ZFR_UPPER_LID_DOWN, side)] = 0.28 * fmax(0.0, -follow);
    weights[zfr_channel(ZFR_LOWER_LID_UP, side)] = 0.12 * fmax(0.0, follow);
    weights[zfr_channel(ZFR_LOWER_LID_DOWN, side)] = 0.12 * fmax(0.0, -follow);
    joints->upper_lid[side] = 7.0 * follow - 30.0 * blink;
    joints->lower_lid[side] = 3.0 * follow + 8.0 * blink;
    return (zb_eye){.yaw = 35.0 * yaw, .pitch = 25.0 * pitch, .closure = blink};
}

enum zcontract_err zfr_step(zfr_rig *rig, const zfr_controls *controls, double dt,
                           zfr_joints *joints, double *weights, size_t capacity)
{
    if (!rig || !controls || !joints || !weights)
        return ZCONTRACT_INVALID_ARG;
    if (capacity < ZFR_WEIGHT_COUNT)
        return ZCONTRACT_CAPACITY;
    if (!isfinite(dt) || dt <= 0.0 || !valid_controls(controls))
        return ZCONTRACT_OUT_OF_RANGE;
    if (!valid_rig(rig))
        return ZCONTRACT_CORRUPT;

    advance(rig, controls, dt);
    double jaw_open = 0.5 * (rig->value[ZFR_JAW_OPEN][ZFR_LEFT] + rig->value[ZFR_JAW_OPEN][ZFR_RIGHT]);
    joints->jaw_pitch = 32.0 * jaw_open;
    joints->jaw_yaw = 12.0 * (rig->value[ZFR_JAW_SHIFT][ZFR_RIGHT] - rig->value[ZFR_JAW_SHIFT][ZFR_LEFT]);
    joints->eyes.left = emit_side(rig, ZFR_LEFT, jaw_open, joints, weights);
    joints->eyes.right = emit_side(rig, ZFR_RIGHT, jaw_open, joints, weights);
    return ZCONTRACT_OK;
}
