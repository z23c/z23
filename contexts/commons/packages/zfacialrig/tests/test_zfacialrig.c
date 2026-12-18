/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#undef NDEBUG
#include <assert.h>

#include "zfacialrig/zfacialrig.h"

#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

static void near(double actual, double expected)
{
    assert(fabs(actual - expected) < 1e-8);
}

static void hash_value(struct zcontract_digest *digest, double value)
{
    /* Fixed-point, low byte first, independent of floating-point layout. */
    uint32_t bits = (uint32_t)lround(value * 1000000.0);
    unsigned char bytes[4];
    for (size_t i = 0; i < sizeof bytes; ++i)
        bytes[i] = (unsigned char)((bits >> (8 * i)) & UINT32_C(255));
    assert(zcontract_digest_update(digest, bytes, sizeof bytes) == ZCONTRACT_OK);
}

static void hash_frame(struct zcontract_digest *digest, const zfr_joints *joints,
                       const double *weights)
{
    for (size_t i = 0; i < ZFR_WEIGHT_COUNT; ++i) {
        assert(weights[i] >= 0.0 && weights[i] <= 1.0);
        hash_value(digest, weights[i]);
    }
    hash_value(digest, joints->jaw_pitch);
    hash_value(digest, joints->jaw_yaw);
    const zb_eye eyes[] = {joints->eyes.left, joints->eyes.right};
    for (size_t side = 0; side < ZFR_SIDE_COUNT; ++side) {
        hash_value(digest, eyes[side].yaw);
        hash_value(digest, eyes[side].pitch);
        hash_value(digest, eyes[side].closure);
        hash_value(digest, joints->upper_lid[side]);
        hash_value(digest, joints->lower_lid[side]);
    }
}

static void corrective_rules(struct zcontract_digest *digest)
{
    zfr_controls controls = {0};
    zfr_layer *base = &controls.layer[ZFR_BASE_EMOTION];
    base->weight = 1.0;
    base->target[ZFR_SMILE][ZFR_LEFT] = 0.9;
    base->target[ZFR_SMILE][ZFR_RIGHT] = 0.3;
    base->target[ZFR_LIP_PRESS][ZFR_LEFT] = 1.0;
    base->target[ZFR_LIP_SEAL][ZFR_LEFT] = 1.0;
    base->target[ZFR_EYE_WIDE][ZFR_LEFT] = base->target[ZFR_EYE_WIDE][ZFR_RIGHT] = 1.0;
    zfr_layer *gaze = &controls.layer[ZFR_GAZE_BLINK];
    gaze->weight = 1.0;
    gaze->target[ZFR_BLINK][ZFR_LEFT] = 1.0;

    zfr_rig rig = {0};
    zfr_joints joints;
    double weights[ZFR_WEIGHT_COUNT + 1] = {[ZFR_WEIGHT_COUNT] = 7.0};
    assert(zfr_step(&rig, &controls, 4.0, &joints, weights, ZFR_WEIGHT_COUNT + 1) == ZCONTRACT_OK);
    assert(joints.eyes.left.closure == 1.0);
    assert(weights[zfr_channel(ZFR_EYE_WIDE, ZFR_LEFT)] == 0.0);
    near(weights[zfr_channel(ZFR_EYE_WIDE, ZFR_RIGHT)], 1.0);
    near(weights[zfr_channel(ZFR_LIP_PRESS, ZFR_LEFT)], 1.0);
    hash_frame(digest, &joints, weights);

    base->target[ZFR_JAW_OPEN][ZFR_LEFT] = base->target[ZFR_JAW_OPEN][ZFR_RIGHT] = 0.8;
    base->target[ZFR_JAW_SHIFT][ZFR_RIGHT] = 0.5;
    assert(zfr_step(&rig, &controls, 0.08, &joints, weights, ZFR_WEIGHT_COUNT) == ZCONTRACT_OK);
    double open = 0.8 * (1.0 - exp(-1.0));
    near(weights[zfr_channel(ZFR_LIP_PRESS, ZFR_LEFT)], 1.0 - open);
    near(weights[zfr_channel(ZFR_JAW_SMILE_CORRECTIVE, ZFR_LEFT)], 0.9 * open);
    hash_frame(digest, &joints, weights);

    assert(zfr_step(&rig, &controls, DBL_MAX, &joints, weights, ZFR_WEIGHT_COUNT) == ZCONTRACT_OK);
    assert(weights[zfr_channel(ZFR_EYE_WIDE, ZFR_LEFT)] == 0.0);
    near(weights[zfr_channel(ZFR_LIP_PRESS, ZFR_LEFT)], 0.2);
    near(weights[zfr_channel(ZFR_LIP_SEAL, ZFR_LEFT)], 0.2);
    near(weights[zfr_channel(ZFR_JAW_SMILE_CORRECTIVE, ZFR_LEFT)], 0.72);
    near(weights[zfr_channel(ZFR_JAW_SMILE_CORRECTIVE, ZFR_RIGHT)], 0.24);
    near(joints.jaw_pitch, 25.6);
    near(joints.jaw_yaw, 6.0);
    assert(weights[ZFR_WEIGHT_COUNT] == 7.0);
    hash_frame(digest, &joints, weights);
}

static void check_dynamics(const zfr_rig *rig, const zfr_joints *joints,
                           const double *weights)
{
    near(joints->jaw_pitch, 32.0 * weights[zfr_channel(ZFR_JAW_OPEN, ZFR_LEFT)]);
    near(joints->eyes.left.closure, weights[zfr_channel(ZFR_BLINK, ZFR_LEFT)]);
    near(joints->eyes.right.closure, 0.0);
    for (size_t au = 0; au < ZFR_AU_COUNT; ++au)
        for (size_t side = 0; side < ZFR_SIDE_COUNT; ++side)
            assert(fabs(rig->velocity[au][side]) <= 1.0 / 0.06);
}

static void layered_sequence(struct zcontract_digest *digest)
{
    static const enum zfac_viseme sequence[] = {
        ZFAC_AA, ZFAC_EE, ZFAC_MBP, ZFAC_OO, ZFAC_TH, ZFAC_FV, ZFAC_SS, ZFAC_SIL
    };
    zfr_controls controls = {0};
    zfr_layer *base = &controls.layer[ZFR_BASE_EMOTION];
    zfr_layer *speech_layer = &controls.layer[ZFR_SPEECH_VISEME];
    zfr_layer *gaze = &controls.layer[ZFR_GAZE_BLINK];
    assert(zfr_emotion(base, ZFAC_JOY) == ZCONTRACT_OK);
    base->target[ZFR_BROW_INNER_RAISE][ZFR_LEFT] = 1.0;
    gaze->weight = 1.0;
    zfr_layer *micro = &controls.layer[ZFR_MICRO_OVERRIDE];
    micro->weight = 0.5;
    micro->override[ZFR_SMILE][ZFR_LEFT] = true;
    micro->target[ZFR_SMILE][ZFR_RIGHT] = 0.6;

    zfr_rig rig = {0};
    zfr_joints joints = {0};
    double weights[ZFR_WEIGHT_COUNT];
    double brow_before = 0.0;
    const double dt = 1.0 / 60.0;
    for (size_t frame = 0; frame < 120; ++frame) {
        zfac_speech speech = {0};
        speech.w[sequence[frame / 15]] = 1.0;
        assert(zfr_visemes(speech_layer, &speech) == ZCONTRACT_OK);
        speech_layer->weight = 0.8;
        if (frame == 30) {
            brow_before = rig.value[ZFR_BROW_INNER_RAISE][ZFR_LEFT];
            base->target[ZFR_BROW_INNER_RAISE][ZFR_LEFT] = 0.0;
        }
        gaze->target[ZFR_BLINK][ZFR_LEFT] = (frame >= 30 && frame < 36) ||
                                           (frame >= 70 && frame < 76);
        controls.gaze_pitch[ZFR_RIGHT] = frame >= 90 ? -20.0 : 0.0;
        controls.gaze_yaw[ZFR_RIGHT] = 8.0;
        double previous_lid = joints.upper_lid[ZFR_RIGHT];
        double previous_blink = joints.eyes.left.closure;
        assert(zfr_step(&rig, &controls, dt, &joints, weights, ZFR_WEIGHT_COUNT) == ZCONTRACT_OK);
        check_dynamics(&rig, &joints, weights);
        if (frame == 30) {
            double brow_relaxation = 1.0 - weights[zfr_channel(ZFR_BROW_INNER_RAISE, ZFR_LEFT)] / brow_before;
            assert(joints.eyes.left.closure > brow_relaxation);
            near(joints.eyes.left.closure, 1.0 - exp(-dt / 0.06));
        }
        if (frame == 36)
            near(joints.eyes.left.closure, previous_blink * exp(-dt / 0.12));
        if (frame >= 90) {
            assert(previous_lid > joints.upper_lid[ZFR_RIGHT]);
            assert(joints.upper_lid[ZFR_RIGHT] > -5.6);
            assert(weights[zfr_channel(ZFR_LOWER_LID_DOWN, ZFR_RIGHT)] > 0.0);
        }
        hash_frame(digest, &joints, weights);
    }
    near(weights[zfr_channel(ZFR_SMILE, ZFR_LEFT)], 0.45 * (1.0 - exp(-2.0 / 0.18)));
    near(weights[zfr_channel(ZFR_SMILE, ZFR_RIGHT)], 1.0 - exp(-2.0 / 0.18));
    near(joints.eyes.right.yaw, 8.0 * (1.0 - exp(-2.0 / 0.09)));
}

enum invalid_field {
    BAD_DT, BAD_LAYER, BAD_TARGET, BAD_PITCH, BAD_YAW, BAD_STATE,
    NULL_RIG, NULL_CONTROLS, NULL_JOINTS, NULL_WEIGHTS, SHORT_SPAN
};

typedef struct {
    zfr_rig rig, *rig_arg;
    zfr_controls controls, *controls_arg;
    zfr_joints joints, *joints_arg;
    double weights[ZFR_WEIGHT_COUNT], *weights_arg;
    double dt;
    size_t capacity;
} fixture;

static void invalidate(fixture *f, enum invalid_field field, double value)
{
    switch (field) {
    case BAD_DT: f->dt = value; break;
    case BAD_LAYER: f->controls.layer[ZFR_MICRO_OVERRIDE].weight = value; break;
    case BAD_TARGET: f->controls.layer[ZFR_MICRO_OVERRIDE].target[ZFR_TONGUE_TIP][ZFR_RIGHT] = value; break;
    case BAD_PITCH: f->controls.gaze_pitch[ZFR_LEFT] = value; break;
    case BAD_YAW: f->controls.gaze_yaw[ZFR_RIGHT] = value; break;
    case BAD_STATE: f->rig.value[ZFR_CHEEK_RAISE][ZFR_LEFT] = value; break;
    case NULL_RIG: f->rig_arg = NULL; break;
    case NULL_CONTROLS: f->controls_arg = NULL; break;
    case NULL_JOINTS: f->joints_arg = NULL; break;
    case NULL_WEIGHTS: f->weights_arg = NULL; break;
    case SHORT_SPAN: --f->capacity; break;
    }
}

static void fail_closed(void)
{
    static const struct {
        enum invalid_field field;
        double value;
        enum zcontract_err error;
    } cases[] = {
        {BAD_DT, 0.0, ZCONTRACT_OUT_OF_RANGE}, {BAD_DT, -0.1, ZCONTRACT_OUT_OF_RANGE},
        {BAD_DT, NAN, ZCONTRACT_OUT_OF_RANGE}, {BAD_DT, INFINITY, ZCONTRACT_OUT_OF_RANGE},
        {BAD_LAYER, NAN, ZCONTRACT_OUT_OF_RANGE}, {BAD_LAYER, INFINITY, ZCONTRACT_OUT_OF_RANGE},
        {BAD_LAYER, -0.001, ZCONTRACT_OUT_OF_RANGE}, {BAD_LAYER, 1.001, ZCONTRACT_OUT_OF_RANGE},
        {BAD_TARGET, NAN, ZCONTRACT_OUT_OF_RANGE}, {BAD_TARGET, -INFINITY, ZCONTRACT_OUT_OF_RANGE},
        {BAD_TARGET, -0.001, ZCONTRACT_OUT_OF_RANGE}, {BAD_TARGET, 1.001, ZCONTRACT_OUT_OF_RANGE},
        {BAD_PITCH, NAN, ZCONTRACT_OUT_OF_RANGE}, {BAD_PITCH, -INFINITY, ZCONTRACT_OUT_OF_RANGE},
        {BAD_YAW, NAN, ZCONTRACT_OUT_OF_RANGE}, {BAD_YAW, INFINITY, ZCONTRACT_OUT_OF_RANGE},
        {BAD_STATE, NAN, ZCONTRACT_CORRUPT}, {SHORT_SPAN, 0.0, ZCONTRACT_CAPACITY},
        {NULL_RIG, 0.0, ZCONTRACT_INVALID_ARG}, {NULL_CONTROLS, 0.0, ZCONTRACT_INVALID_ARG},
        {NULL_JOINTS, 0.0, ZCONTRACT_INVALID_ARG}, {NULL_WEIGHTS, 0.0, ZCONTRACT_INVALID_ARG},
    };
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; ++i) {
        fixture f = {.dt = 0.01, .capacity = ZFR_WEIGHT_COUNT};
        f.rig_arg = &f.rig;
        f.controls_arg = &f.controls;
        f.joints_arg = &f.joints;
        f.weights_arg = f.weights;
        f.controls.layer[ZFR_BASE_EMOTION].weight = 1.0;
        f.controls.layer[ZFR_BASE_EMOTION].target[ZFR_SMILE][ZFR_LEFT] = 0.9;
        assert(zfr_step(&f.rig, &f.controls, f.dt, &f.joints, f.weights, f.capacity) == ZCONTRACT_OK);
        invalidate(&f, cases[i].field, cases[i].value);
        unsigned char before[sizeof f];
        memcpy(before, &f, sizeof before);
        assert(zfr_step(f.rig_arg, f.controls_arg, f.dt, f.joints_arg, f.weights_arg,
                        f.capacity) == cases[i].error);
        assert(memcmp(&f, before, sizeof f) == 0);
    }
}

static void check_mesh(const double *weights)
{
    const zb_vertex base = {.normal = {.z = 1.0}};
    const zb_delta jaw = {.offset = {.position = {.y = -1.0}}};
    const zb_delta correction = {.offset = {.position = {.y = 0.25}}};
    const size_t jaw_channel = zfr_channel(ZFR_JAW_OPEN, ZFR_LEFT);
    const size_t correction_channel = zfr_channel(ZFR_JAW_SMILE_CORRECTIVE, ZFR_LEFT);
    const zb_shape shapes[] = {
        {.deltas = &jaw, .count = 1, .drivers = &jaw_channel, .arity = 1, .mode = ZB_PRODUCT},
        {.deltas = &correction, .count = 1, .drivers = &correction_channel, .arity = 1, .mode = ZB_PRODUCT},
    };
    zb_vertex out;
    assert(zb_compose(&base, 1, shapes, 2, weights, ZFR_WEIGHT_COUNT, &out, 1));
    near(out.position.y, -0.8 + 0.25 * 0.72);
}

static void mesh_integration(void)
{
    zfr_controls controls = {0};
    assert(zfr_emotion(&controls.layer[ZFR_BASE_EMOTION], ZFAC_JOY) == ZCONTRACT_OK);
    controls.layer[ZFR_BASE_EMOTION].target[ZFR_JAW_OPEN][ZFR_LEFT] = 0.8;
    controls.layer[ZFR_BASE_EMOTION].target[ZFR_JAW_OPEN][ZFR_RIGHT] = 0.8;
    zfr_rig rig = {0};
    zfr_joints joints;
    double weights[ZFR_WEIGHT_COUNT];
    assert(zfr_step(&rig, &controls, 4.0, &joints, weights, ZFR_WEIGHT_COUNT) == ZCONTRACT_OK);
    check_mesh(weights);
}

int main(void)
{
    struct zcontract_digest digest;
    zcontract_digest_init(&digest);
    corrective_rules(&digest);
    layered_sequence(&digest);
    fail_closed();
    mesh_integration();
    uint64_t observed = zcontract_digest_finish(&digest);
    assert(observed == UINT64_C(0x66a5ebffd9c44c7d));
    printf("%016" PRIx64 "\n", observed);
    return 0;
}
