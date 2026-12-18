/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zlightprobe/zlightprobe.h"
#include <stdio.h>

int main(void)
{
    zlp_sh sky = {};
    double sunlight[3] = {1, 0.8, 0.5}, rgb[3];
    zlp_vec up = {0, 0, 1};
    if (!zlp_project(&sky, up, sunlight, 1) ||
        !zlp_irradiance(&sky, &sky) || !zlp_dering(&sky, &sky) ||
        !zlp_eval(&sky, up, rgb)) return 1;
    printf("Upward irradiance %.6f %.6f %.6f\n", rgb[0], rgb[1], rgb[2]);
    return 0;
}
