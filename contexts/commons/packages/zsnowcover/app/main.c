/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zsnowcover/zsnowcover.h"

#include <stdio.h>

static bool advance(zsc_state *pack, const zsc_config *config,
                    zsc_environment env, const zwx_conditions *weather)
{
    for (unsigned elapsed = 0; elapsed < 600; elapsed += 10) {
        if (zsc_step(pack, config, weather, &env, 10.0) != ZCONTRACT_OK)
            return false;
    }
    return true;
}

int main(void)
{
    static const struct {
        const char *name;
        zrc_vec3 normal;
        double shelter;
    } sites[] = {
        {"road", {0.0, 1.0, 0.0}, 0.0},
        {"roof", {0.4226182617406994, 0.9063077870366499, 0.0}, 0.0},
        {"cliff", {0.9396926207859084, 0.3420201433256688, 0.0}, 0.0},
        {"awning", {0.0, 1.0, 0.0}, 1.0}
    };
    zsc_config config = zsc_defaults();
    zwx_conditions snow = {.snow_rate_mm_h = 35.0}, clear = {0};
    const zmat_pbr asphalt = {
        .base_color = {0.08f, 0.08f, 0.08f, 1.0f},
        .roughness = 0.83f, .reflectance = 0.5f,
        .normal_scale = 1.0f, .ao_strength = 1.0f
    };
    puts("site    snow depth (m)   thaw depth (m)   runoff (mm/s)   shaded red");
    for (unsigned i = 0; i < sizeof sites / sizeof sites[0]; ++i) {
        zsc_state pack = {0};
        zsc_environment env = {
            .surface_normal = sites[i].normal, .wind_mps = {8.0, 0.0, 0.0},
            .temp_c = -6.0, .shelter = sites[i].shelter
        };
        if (!advance(&pack, &config, env, &snow))
            return 1;
        double peak = pack.depth_m;
        env.temp_c = 8.0;
        env.solar_w_m2 = 500.0 * (1.0 - env.shelter);
        if (!advance(&pack, &config, env, &clear))
            return 1;
        zmat_pbr material;
        zrc_vec3 normal;
        if (zsc_modulate(&pack, &config, &asphalt, env.surface_normal, env.surface_normal,
                         i, &material, &normal) != ZCONTRACT_OK)
            return 1;
        printf("%-6s  %14.6f   %14.6f   %13.6f   %6.3f\n",
               sites[i].name, peak, pack.depth_m, pack.runoff_mmps, material.base_color[0]);
    }
    return 0;
}
