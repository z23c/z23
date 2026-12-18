/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zposeblend/zposeblend.h"
#include <stdio.h>

int main(void)
{
    const zp_point speeds[] = {{0,0}, {1,0}, {0,1}};
    const zp_bone bones[] = {{SIZE_MAX,1}, {0,0}, {0,1}};
    const zp_joint idle = {0,0,0,{0,0,0,1}};
    zp_joint run[] = {idle, idle, idle}, aim[] = {idle, idle, idle};
    run[1].x = 1;
    aim[2].rotation = (zp_quat){0,0,1,0};
    double w[3], mask[3];
    zp_motion fade;
    if (!zp_weights(speeds, 3, (zp_point){0.8,0.2}, ZP_POLAR, w, 3)
        || !zp_mask(bones, 3, mask, 3)
        || !zp_pose(run, aim, 3, ZP_SLERP, w[1], mask, run, 3)
        || !zp_quintic((zp_motion){0.2,0,0}, 0.4, 0.2, &fade)) return 1;
    printf("stride %.3f  torso z %.3f  residual %.3f\n", run[1].x, run[2].rotation.z, fade.x);
    return 0;
}
