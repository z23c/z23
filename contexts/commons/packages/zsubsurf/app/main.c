/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zsubsurf/zsubsurf.h"
#include <stdio.h>

int main(void)
{
    zs_sample s;
    zs_scattering hair;
    zs_fiber fiber = {0.04, 0.3, 0.35, 0.2, 0.6, 0.1};
    zs_skin_response skin;
    zs_rgb a = {{0.9, 0.7, 0.5}}, rd;
    if (!zs_sample_radius(0.5, zs_dermis_mm.c[0], &s) ||
        !zs_diffusion(s.radius, &a, &zs_dermis_mm, &rd) ||
        !zs_hair(&fiber, 0.1, -0.1, 3, &hair) ||
        !zs_skin(0.75, 0.98, 0.04, 0.7, 0.2, 0.5, &skin)) return 1;
    printf("radius %.6f mm, pdf %.6f/mm, red diffusion %.6f/mm^2\n",
           s.radius, s.pdf, rd.c[0]);
    printf("hair RGB %.6f %.6f %.6f, skin transmission %.6f\n",
           hair.total.c[0], hair.total.c[1], hair.total.c[2], skin.transmission);
    return 0;
}
