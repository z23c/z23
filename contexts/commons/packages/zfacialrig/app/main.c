/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zfacialrig/zfacialrig.h"

#include <stdio.h>

int main(void)
{
    zfr_rig rig = {0};
    zfr_controls controls = {0};
    const zfac_speech speech = {.w = {[ZFAC_AA] = 0.8}};
    zfr_layer *gaze = &controls.layer[ZFR_GAZE_BLINK];
    gaze->weight = 1.0;
    gaze->target[ZFR_BLINK][ZFR_LEFT] = 1.0;
    controls.gaze_pitch[ZFR_RIGHT] = -12.0;

    if (zfr_emotion(&controls.layer[ZFR_BASE_EMOTION], ZFAC_JOY) != ZCONTRACT_OK ||
        zfr_visemes(&controls.layer[ZFR_SPEECH_VISEME], &speech) != ZCONTRACT_OK)
        return 1;

    zfr_joints joints;
    double weights[ZFR_WEIGHT_COUNT];
    for (size_t frame = 0; frame < 24; ++frame) {
        if (frame == 6)
            gaze->target[ZFR_BLINK][ZFR_LEFT] = 0.0;
        if (zfr_step(&rig, &controls, 1.0 / 60.0, &joints, weights, ZFR_WEIGHT_COUNT) != ZCONTRACT_OK)
            return 1;
    }
    printf("jaw pitch %.2f degrees, left closure %.3f, right upper lid %.2f degrees, "
           "left jaw-smile corrective %.3f\n",
           joints.jaw_pitch, joints.eyes.left.closure, joints.upper_lid[ZFR_RIGHT],
           weights[zfr_channel(ZFR_JAW_SMILE_CORRECTIVE, ZFR_LEFT)]);
    return 0;
}
