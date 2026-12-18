/* SPDX-License-Identifier: Apache-2.0 */
#include "zfluid/zfluid.h"

#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <time.h>

#define DEMO_WIDTH 48u
#define DEMO_HEIGHT 40u

static zfl_grid2d grid;

static uint32_t demo_index(uint32_t x, uint32_t y)
{
    return y * DEMO_WIDTH + x;
}

static void seed_explosion(uint32_t frame)
{
    float pulse = 1.0f - (float)frame / 30.0f;
    for (uint32_t y = 4u; y < 14u; ++y)
        for (uint32_t x = 9u; x < 20u; ++x) {
            float dx = (float)x - 14.0f;
            float dy = (float)y - 8.0f;
            float r2 = dx * dx + dy * dy;
            uint32_t i = demo_index(x, y);
            if (r2 < 16.0f && !grid.solid[i]) {
                float falloff = (1.0f - r2 / 16.0f) * pulse;
                grid.density[i] = fminf(2.0f, grid.density[i] + falloff);
                grid.temperature[i] = fmaxf(grid.temperature[i], 5.0f * falloff);
                grid.fuel[i] = fmaxf(grid.fuel[i], falloff);
                grid.u[i] += 0.08f * dx * falloff;
                grid.v[i] += 0.08f * dy * falloff + 0.1f * falloff;
            }
        }
}

static void seed_jet(void)
{
    for (uint32_t y = 22u; y < 29u; ++y)
        for (uint32_t x = 3u; x < 8u; ++x) {
            float dx = ((float)x - 4.0f) / 4.0f;
            float dy = ((float)y - 25.0f) / 3.0f;
            float r2 = dx * dx + dy * dy;
            uint32_t i = demo_index(x, y);
            if (r2 < 1.0f && !grid.solid[i]) {
                float falloff = 1.0f - r2;
                grid.u[i] = fmaxf(grid.u[i], 5.0f * falloff);
                grid.v[i] += 0.08f * falloff;
                grid.density[i] = fmaxf(grid.density[i], 0.35f * falloff);
                grid.temperature[i] = fmaxf(grid.temperature[i], 3.5f * falloff);
                grid.fuel[i] = fmaxf(grid.fuel[i], falloff);
            }
        }
}

static void build_obstacle(void)
{
    for (uint32_t y = 20u; y < 30u; ++y)
        for (uint32_t x = 23u; x < 27u; ++x)
            (void)zfl_set_solid2d(&grid, x, y, 1);
}

static float plume_center_y(void)
{
    float weighted = 0.0f;
    float total = 0.0f;
    for (uint32_t y = 0u; y < 18u; ++y)
        for (uint32_t x = 8u; x < DEMO_WIDTH; ++x) {
            float d = grid.density[demo_index(x, y)];
            weighted += d * (float)y;
            total += d;
        }
    return (total > 0.0f) ? weighted / total : 0.0f;
}

int main(void)
{
    const float dt = 1.0f / 60.0f;
    clock_t start;
    float initial_y, peak_rise = 0.0f;
    double elapsed_ms;
    if (zfl_init2d(&grid, DEMO_WIDTH, DEMO_HEIGHT) != ZFL_OK)
        return 1;
    grid.pressure_iterations = 40u;
    grid.vorticity = 2.2f;
    grid.buoyancy_alpha = 0.015f;
    grid.buoyancy_beta = 0.12f;
    build_obstacle();
    seed_explosion(0u);
    seed_jet();
    initial_y = plume_center_y();
    start = clock();
    for (uint32_t frame = 0u; frame < 120u; ++frame) {
        float rise;
        if (frame < 28u)
            seed_explosion(frame);
        seed_jet();
        if (zfl_step(&grid, dt) != ZFL_OK)
            return 2;
        rise = plume_center_y() - initial_y;
        peak_rise = fmaxf(peak_rise, rise);
    }
    elapsed_ms = 1000.0 * (double)(clock() - start) / (double)CLOCKS_PER_SEC;
    printf("frames=120 divergence_l2=%g peak_buoyancy_rise_cells=%g\n",
           (double)zfl_divergence2d(&grid), (double)peak_rise);
    printf("ms_per_step=%g digest=%016" PRIx64 "\n",
           elapsed_ms / 120.0, zfl_digest2d(&grid));
    return 0;
}
