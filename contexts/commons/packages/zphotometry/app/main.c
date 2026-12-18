/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zphotometry/zphotometry.h"
#include <stdio.h>

int main(void)
{
    const double theta[] = {0, ZPHOTOMETRY_PI / 2};
    const double phi[] = {0};
    const double cd[] = {100, 0};
    zphotometry_web web = {2, 1, 2, theta, phi, cd};
    zphotometry_exposure camera;
    zphotometry_rgb white;
    if (!zphotometry_camera(16, 0.01, 100, 0.65, &camera) ||
        !zphotometry_cct(6504, &white)) return 1;
    double lux = zphotometry_ray_lux(zphotometry_sample(&web, 0, 0), 2, 1);
    printf("Luminaire %.3f lm, on axis at 2 m %.3f lux\n", zphotometry_flux(&web), lux);
    printf("EV100 %.6f, saturation %.2f nits, linear white %.4f %.4f %.4f\n",
           camera.ev100, camera.max_nits, white.r, white.g, white.b);
    return 0;
}
