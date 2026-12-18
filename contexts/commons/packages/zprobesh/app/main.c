/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zprobesh/zprobesh.h"
#include <stdio.h>

int main(void)
{
    zp_sample sky[6] = {};
    for (int i = 0; i < 6; i++) {
        sky[i].direction.v[i/2] = i%2 ? -1 : 1;
        sky[i].rgb = (zp_vec){{1, 0.75, 0.5}};
        sky[i].solid_angle = 2.09439510239319549;
    }
    zp_sh field;
    zp_vec light;
    if (!zp_project(sky, 6, 6, &field) || !zp_convolve(&field, false, &field)
        || !zp_eval(&field, (zp_vec){{0, 0, 1}}, &light)) return 1;
    printf("Diffuse irradiance %.9f %.9f %.9f\n", light.v[0], light.v[1], light.v[2]);
    return 0;
}
