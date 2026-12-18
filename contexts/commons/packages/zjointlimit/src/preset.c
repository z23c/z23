/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zjointlimit/zjointlimit.h"

#define RAD(deg) ((deg) * (ZJL_PI / 180.0))

/* Conservative adult animation envelopes. Hinge axes point toward flexion.
 * Swing presets use +Z along the bone and +X as the first swing axis. */
static const zjl_limit presets[] = {
    [ZJL_PELVIS] = {ZJL_FREE, {0,0,1}, {1,0,0}, 0, 0, 0, 0, 0},
    [ZJL_SHOULDER] = {ZJL_SWING_TWIST_ELLIPTICAL, {0,0,1}, {1,0,0},
                      RAD(100), RAD(75), RAD(-65), RAD(80), RAD(12)},
    [ZJL_ELBOW] = {ZJL_HINGE, {1,0,0}, {0,0,0}, 0, 0, 0, RAD(145), RAD(12)},
    [ZJL_WRIST] = {ZJL_SADDLE_2DOF, {0,0,1}, {1,0,0},
                   RAD(65), RAD(25), 0, 0, RAD(8)},
    [ZJL_HIP] = {ZJL_SWING_TWIST_ELLIPTICAL, {0,0,1}, {1,0,0},
                 RAD(80), RAD(40), RAD(-35), RAD(45), RAD(10)},
    [ZJL_KNEE] = {ZJL_HINGE, {1,0,0}, {0,0,0}, 0, 0, 0, RAD(135), RAD(12)},
    [ZJL_ANKLE] = {ZJL_SADDLE_2DOF, {0,0,1}, {1,0,0},
                   RAD(25), RAD(15), 0, 0, RAD(6)},
    [ZJL_LUMBAR] = {ZJL_SWING_TWIST_ELLIPTICAL, {0,0,1}, {1,0,0},
                    RAD(20), RAD(12), RAD(-8), RAD(8), RAD(4)},
    [ZJL_THORACIC] = {ZJL_SWING_TWIST_CIRCULAR, {0,0,1}, {1,0,0},
                      RAD(12), RAD(12), RAD(-15), RAD(15), RAD(4)},
    [ZJL_NECK] = {ZJL_SWING_TWIST_ELLIPTICAL, {0,0,1}, {1,0,0},
                  RAD(45), RAD(35), RAD(-65), RAD(65), RAD(8)}
};

enum zcontract_err zjl_preset(zjl_anatomy anatomy, zjl_limit *out)
{
    if (!out) return ZCONTRACT_INVALID_ARG;
    if (anatomy < ZJL_PELVIS || anatomy > ZJL_NECK) return ZCONTRACT_OUT_OF_RANGE;
    *out = presets[anatomy];
    return ZCONTRACT_OK;
}
