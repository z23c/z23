/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zspectral/zspectral.h"
#include <stdio.h>

int main(void)
{
    double nm[4], light[4], color[4];
    if (!zs_sample(.42, nm)) return 1;
    for (int i = 0; i < 4; ++i) {
        double r = zs_film(nm[i], 320, 1.33, 1, .85);
        light[i] = zs_planck(nm[i], 5800) * 1e-9 * r;
        printf("%.1f nm  R %.6f\n", nm[i], r);
    }
    if (!zs_encode(nm, light, ZS_SRGB, color)) return 1;
    printf("Linear RGB %.6g %.6g %.6g  radiance %.6g W/(m^2 sr)\n",
           color[0], color[1], color[2], color[3]);
    return 0;
}
