/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zblendshape/zblendshape.h"
#include <inttypes.h>
#include <stdio.h>

int main(void)
{
    const zb_vertex lip = {{0.02,-0.04,0.03}, {0,0,1}};
    const zb_delta moves[] = {
        {0, {{0.01,0.01,0}, {0.1,0,0}}},
        {0, {{0,-0.02,0}, {0,-0.1,0}}},
        {0, {{-0.004,0,0.003}, {-0.02,0,0}}}
    };
    const size_t ids[] = {0,1};
    const zb_shape shapes[] = {
        {moves,1,ids,1,ZB_PRODUCT}, {moves+1,1,ids+1,1,ZB_PRODUCT},
        {moves+2,1,ids,2,ZB_PRODUCT}
    };
    const zb_cue speech[] = {{0,0,0.1,0.2,1}, {1,0.1,0.2,0.3,1}};
    for (int frame = 0; frame <= 12; ++frame) {
        double t = frame / 40.0, w[2];
        zb_vertex pose;
        zb_eyes eyes;
        uint64_t digest;
        if (!zb_visemes(speech, 2, t, w, 2) ||
            !zb_compose(&lip, 1, shapes, 3, w, 2, &pose, 1) ||
            !zb_track((zb_eyes){}, (zb_vec){0,0.05,0.5}, 0.064, t/0.08, t-0.1, &eyes) ||
            !zb_digest(&pose, 1, eyes, &digest)) {
            fputs("Invalid facial frame\n", stderr);
            return 1;
        }
        printf("%.3f lip_y %.6f yaw %.3f %.3f lid %.3f %016" PRIx64 "\n",
               t, pose.position.y, eyes.left.yaw, eyes.right.yaw, eyes.left.closure, digest);
    }
    return 0;
}
