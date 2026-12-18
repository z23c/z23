/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZFACIALRIG_H
#define ZFACIALRIG_H

#include "zblendshape/zblendshape.h"
#include "zcontract/zcontract.h"
#include "zfacial/zfacial.h"

enum zfr_side { ZFR_LEFT, ZFR_RIGHT, ZFR_SIDE_COUNT };

enum zfr_au {
    ZFR_BROW_INNER_RAISE, ZFR_BROW_OUTER_RAISE, ZFR_BROW_LOWER, ZFR_BROW_FURROW,
    ZFR_EYE_WIDE, ZFR_CHEEK_RAISE, ZFR_EYE_SQUINT, ZFR_BLINK,
    ZFR_NOSE_SNEER, ZFR_UPPER_LIP_RAISE, ZFR_SMILE, ZFR_DIMPLE,
    ZFR_FROWN, ZFR_LOWER_LIP_DEPRESS, ZFR_CHIN_RAISE, ZFR_LIP_PUCKER,
    ZFR_LIP_STRETCH, ZFR_LIP_FUNNEL, ZFR_LIP_TIGHTEN, ZFR_LIP_PRESS,
    ZFR_LIPS_PART, ZFR_JAW_OPEN, ZFR_JAW_STRETCH, ZFR_JAW_FORWARD,
    ZFR_JAW_SHIFT, ZFR_CHEEK_PUFF, ZFR_CHEEK_SUCK, ZFR_TONGUE_OUT,
    ZFR_LIP_SEAL, ZFR_LIP_BITE, ZFR_TONGUE_TIP,
    ZFR_EYE_LOOK_UP, ZFR_EYE_LOOK_DOWN, ZFR_EYE_LOOK_LEFT, ZFR_EYE_LOOK_RIGHT,
    ZFR_AU_COUNT
};

enum zfr_layer_id {
    ZFR_BASE_EMOTION, ZFR_SPEECH_VISEME, ZFR_GAZE_BLINK, ZFR_MICRO_OVERRIDE,
    ZFR_LAYER_COUNT
};

enum zfr_derived_shape {
    ZFR_JAW_SMILE_CORRECTIVE = ZFR_AU_COUNT,
    ZFR_UPPER_LID_UP, ZFR_UPPER_LID_DOWN, ZFR_LOWER_LID_UP, ZFR_LOWER_LID_DOWN,
    ZFR_SHAPE_COUNT
};

/* Two adjacent channels per shape, left first. Pass a valid shape and side. */
size_t zfr_channel(size_t shape, enum zfr_side side);
#define ZFR_WEIGHT_COUNT (ZFR_SHAPE_COUNT * ZFR_SIDE_COUNT)

typedef struct {
    double weight;
    double target[ZFR_AU_COUNT][ZFR_SIDE_COUNT];
    /* Only the micro layer uses this mask. Selected targets can override with zero. */
    bool override[ZFR_AU_COUNT][ZFR_SIDE_COUNT];
} zfr_layer;

typedef struct {
    zfr_layer layer[ZFR_LAYER_COUNT];
    /* Degrees, positive up and toward the subject's right. */
    double gaze_pitch[ZFR_SIDE_COUNT], gaze_yaw[ZFR_SIDE_COUNT];
} zfr_controls;

/* Zero-initialize for a neutral pose. Read-only to callers after initialization.
   Velocities are in normalized action units per second. */
typedef struct {
    double value[ZFR_AU_COUNT][ZFR_SIDE_COUNT];
    double velocity[ZFR_AU_COUNT][ZFR_SIDE_COUNT];
} zfr_rig;

typedef struct {
    double jaw_pitch, jaw_yaw;
    zb_eyes eyes;
    double upper_lid[ZFR_SIDE_COUNT], lower_lid[ZFR_SIDE_COUNT];
} zfr_joints;

/* Replace a layer with full-weight emotion or speech targets. */
enum zcontract_err zfr_emotion(zfr_layer *layer, enum zfac_emotion emotion);
enum zcontract_err zfr_visemes(zfr_layer *layer, const zfac_speech *speech);

/* All objects and output spans must be disjoint. Seconds in, degrees out.
   On failure, the rig, joints and weights all retain their original bytes. */
enum zcontract_err zfr_step(zfr_rig *rig, const zfr_controls *controls, double dt,
                           zfr_joints *joints, double *weights, size_t capacity);

#endif
