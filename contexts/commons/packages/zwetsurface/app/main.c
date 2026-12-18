/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zwetsurface/zwetsurface.h"

#include <math.h>
#include <stdio.h>

typedef struct {
    const char *name;
    zws_surface surface;
    zws_state state;
    zmat_pbr material;
} demo_surface;

static bool advance(demo_surface *item, const zws_air *air, unsigned seconds)
{
    for (unsigned t = 0; t < seconds; ++t)
        if (zws_step(&item->state, &item->surface, air, 1) != ZCONTRACT_OK)
            return false;
    return true;
}

static bool show(const char *phase, const demo_surface *item, zws_ripple ripple)
{
    zws_sample sample;
    if (zws_apply(&item->state, &item->surface, &item->material,
                  &item->surface.geometric_normal, &ripple, &sample) != ZCONTRACT_OK)
        return false;

    printf("%-5s %-10s wetness %.3f  puddle %.3f mm  red %.3f  roughness %.3f"
           "  normal (% .4f, % .4f, % .4f)\n", phase, item->name,
           item->state.wetness, item->state.puddle_depth_mm,
           (double)sample.material.base_color[0], (double)sample.material.roughness,
           sample.normal.x, sample.normal.y, sample.normal.z);
    return true;
}

int main(void)
{
    zwx_weather storm, clear;
    if (!zwx_init(&storm, ZWX_THUNDERSTORM, 1) || !zwx_init(&clear, ZWX_CLEAR, 1))
        return 1;

    zws_air rain = {storm.current, 0.92, 17, 4};
    zws_air sun = {clear.current, 0.30, 29, 9};
    zmat_pbr asphalt = {{0.25f, 0.23f, 0.21f, 1}, 0, 0.91f, 0.5f, {0}, 1, 1};
    zmat_pbr brick = {{0.4f, 0.15f, 0.08f, 1}, 0, 0.86f, 0.5f, {0}, 1, 1};
    zmat_pbr concrete, steel;
    if (!zmat_pbr_preset(ZMAT_PRESET_CONCRETE, &concrete)
        || !zmat_pbr_preset(ZMAT_PRESET_STEEL, &steel))
        return 1;

    demo_surface surfaces[] = {
        {"asphalt", {{0, 1, 0}, 0.86, 0, 2, 12}, {.wetness = 0}, asphalt},
        {"brick roof", {{0, 1, 1}, 0.77, 0, 2, 12}, {.wetness = 0}, brick},
        {"metal hood", {{0, 1, 0.1}, 0.01, 0, 0, 12}, {.wetness = 0}, steel},
        {"porch", {{0, 1, 0}, 0.65, 1, 2, 12}, {.wetness = 0}, concrete},
        {"brick wall", {{1, 0, 0}, 0.77, 0, 2, 12}, {.wetness = 0}, brick}
    };
    /* A channel in the next tile wets the road across the seam. */
    uint8_t channel[12 * 3] = {0}, mask[6 * 3];
    uint32_t scratch[11 * 3];
    for (size_t y = 0; y < 3; ++y)
        channel[y * 12 + 6] = 1;
    if (zws_bank_cook((zws_raster){channel, sizeof channel, 12, 3},
                      (zws_tile){0, 0, 6, 3}, scratch, 33, mask, sizeof mask)
        != ZCONTRACT_OK)
        return 1;
    for (size_t x = 0; x < 6; ++x) {
        demo_surface road = surfaces[0];
        double bank = 1 - sqrt(mask[6 + x]) / ZWS_BANK_RADIUS;
        road.state.wetness = fmax(road.state.wetness, bank);
        if (!show("bank", &road, (zws_ripple){0}))
            return 1;
    }

    zws_ripple ripple = {0.23, -0.37, 300, rain.weather.rain_rate_mm_h, 7};
    for (unsigned i = 0; i < sizeof surfaces / sizeof *surfaces; ++i) {
        if (!advance(&surfaces[i], &rain, 300) || !show("storm", &surfaces[i], ripple)
            || !advance(&surfaces[i], &sun, 600)
            || !show("dry", &surfaces[i], (zws_ripple){.time_s = 900}))
            return 1;
    }
    return 0;
}
