/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zshadowmap/zshadowmap.h"
#include <stdio.h>

int main(void)
{
    double edges[5];
    if (!zsm_splits(1, 256, 0.6, 4, edges, 5)) return 1;
    zsm_slice s = {.forward = {0,0,1}, .light = {1,-2,1}, .light_up = {0,1,0},
                   .tan_half_y = 0.6, .aspect = 1.5, .resolution = 2048};
    for (int i = 0; i < 4; ++i) {
        s.near_z = edges[i];
        s.far_z = edges[i+1];
        zsm_ortho o;
        if (!zsm_fit(&s, &o)) return 1;
        printf("cascade %d  %.3f to %.3f  texel %.6f\n", i, s.near_z, s.far_z, o.texel);
    }
    return 0;
}
