/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "ztriplanar/ztriplanar.h"

#include <stdio.h>

int main(void)
{
    const struct zcontract_vec3d position = {12.25, 4.5, -3.75};
    const struct zcontract_vec3d normal = {3, 4, 0};
    const struct zcontract_vec3d flat = {0, 0, 1};
    ztp_layers layers = {.use_bottom = true};
    if (!zmat_pbr_preset(ZMAT_PRESET_CONCRETE, &layers.axis[ZTP_X].pbr) ||
        !zmat_pbr_preset(ZMAT_PRESET_GRASS, &layers.axis[ZTP_Y].pbr) ||
        !zmat_pbr_preset(ZMAT_PRESET_WOOD, &layers.bottom.pbr))
        return 1;
    layers.axis[ZTP_X].tangent_normal = (struct zcontract_vec3d){0.3, 0.4, 0.8660254037844386};
    layers.axis[ZTP_Y].tangent_normal = flat;
    layers.axis[ZTP_Z] = layers.axis[ZTP_X];
    layers.bottom.tangent_normal = flat;

    ztp_stochastic projection;
    ztp_material material;
    const double tiling_per_m = 2.0;
    if (!ztp_eval_stochastic(&position, &normal, tiling_per_m, 17, &projection) ||
        !ztp_eval_material(&normal, 4.0, tiling_per_m, &layers, ZTP_WHITEOUT, &material))
        return 1;

    printf("Y projection %.6f %.6f\n", projection.projection.axis[ZTP_Y].uv.u,
           projection.projection.axis[ZTP_Y].uv.v);
    for (unsigned i = 0; i < ZTP_TAPS; ++i) {
        ztp_tap tap = projection.taps[ZTP_Y][i];
        printf("Y sample %.6f %.6f  weight %.6f\n", tap.uv.u, tap.uv.v, tap.weight);
    }
    printf("Base color %.6f %.6f %.6f\n", material.pbr.base_color[0],
           material.pbr.base_color[1], material.pbr.base_color[2]);
    printf("World normal %.6f %.6f %.6f\n",
           material.normal.x, material.normal.y, material.normal.z);
    return 0;
}
