/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zvelvet/zvelvet.h"
#include <stdio.h>

int main(void)
{
    zvelvet_layer layer;
    const zvelvet_cloth satin = {
        .diffuse = {0.1, 0.2, 0.4}, .warp = {0.3, 0.5, 0.9},
        .weft = {0.7, 0.8, 1}, .sheen = {0.4, 0.5, 0.6},
        .alpha_u = 0.12, .alpha_v = 0.45,
        .warp_fraction = 0.7, .yarn_fraction = 0.5
    };
    zvelvet_vec light = {0.8, 0, 0.6}, view = {0, 0.6, 0.8}, rgb;
    if (!zvelvet_prepare(&layer, ZVELVET_CHARLIE, 0.4) ||
        !zvelvet_eval(&layer, &satin, &light, &view, &rgb)) return 1;
    printf("Satin BRDF (1/sr) %.8f %.8f %.8f\n", rgb.x, rgb.y, rgb.z);
    return 0;
}
