/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zbodyfit/zbodyfit.h"

#include <stdio.h>

int main(void)
{
    const zbf_params params = {1.75, 0.0, 0.45, 1.0, 1.0, 0.49, 0.42, 1.0};
    zbf_skeleton rig;
    if (zbf_solve_skeleton(&params, &rig) != ZCONTRACT_OK)
        return 1;

    double low = rig.joints[ZAVT_PELVIS].rest.y;
    double high = rig.joints[ZAVT_CHEST].rest.y;
    double front = 0.6 * rig.capsule.radius_m;
    const zbf_skin_sample skin[] = {
        {{-0.10, low, front}, {0, 0, 1}, {1, 0, 0}},
        {{ 0.10, low, front}, {0, 0, 1}, {1, 0, 0}},
        {{ 0.00, high, front}, {0, 0, 1}, {1, 0, 0}}
    };
    const zbf_binding bind[] = {{0, {0, 0, -0.02}}, {1, {0, 0, 0.01}}, {2, {0, 0, 0}}};
    const zbf_triangle triangle = {{0, 1, 2}};
    const zbf_garment shirt = {
        .skin = skin, .skin_count = 3, .binding = bind, .vertex_count = 3,
        .triangles = &triangle, .triangle_count = 1,
        .layer = ZBF_SHIRT_PANTS, .clearance_m = 0.01
    };
    zbf_fit_vertex stage[3];
    zbf_fit_sample samples[3];
    const zbf_workspace work = {stage, 3, samples, 3};
    zb_vertex fitted[3];
    if (zbf_fit_garment(&shirt, &work, fitted, 3) != ZCONTRACT_OK)
        return 1;
    printf("height %.3f m, mass %.3f kg, capsule radius %.3f m, shirt clearance %.3f m\n",
           rig.crown_y, rig.mass_kg, rig.capsule.radius_m, fitted[0].position.z - front);
    return 0;
}
