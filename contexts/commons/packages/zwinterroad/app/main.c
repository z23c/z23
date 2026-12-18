/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zwinterroad/zwinterroad.h"
#include <inttypes.h>
#include <stdio.h>

int main(void)
{
    struct zwrd_grid grid;
    if (zwrd_grid_init(&grid, 8, 16, -8.0, -32.0, 2.0, -4.0, 8.0) != ZCONTRACT_OK) return 1;

    /* Pass 1: plow clears center lane, Salt_Spreader lays brine strip. */
    double cleared = 0.0;
    if (zwrd_grid_plow_clear(&grid, 0.0, -16.0, 0.0, 4.0, 28.0, 0.85, &cleared) != ZCONTRACT_OK) {
        return 1;
    }
    double total_salt = 0.0;
    for (int step = 0; step < 8; ++step) {
        struct zwrd_spreader_cmd cmd = {
            .world_x = 0.0, .world_z = -4.0 - 3.0 * (double)step,
            .heading_rad = 0.0, .speed_mps = 6.0,
            .flow_rate_g_s = 420.0, .spread_width_m = 6.5,
            .fan_angle_deg = 120.0, .spinner_rpm = 520.0, .dt_s = 0.5
        };
        double dep = 0.0;
        if (zwrd_grid_apply_spreader(&grid, &cmd, &dep) != ZCONTRACT_OK) return 1;
        total_salt += dep;
    }

    struct zwrd_env mild = {
        .air_temp_c = -3.0, .road_subbase_temp_c = -1.5,
        .snowfall_rate_kg_m2_s = 0.0005, .solar_w_m2 = 20.0,
        .wind_mps = 3.0, .traffic_heat_w_m2 = 18.0
    };
    for (int i = 0; i < 12; ++i) {
        if (zwrd_grid_step(&grid, &mild, 60.0) != ZCONTRACT_OK) return 1;
    }

    struct zwrd_surface_params treated;
    struct zwrd_surface_params untreated;
    if (zwrd_grid_sample(&grid, 0.5, -14.0, &treated) != ZCONTRACT_OK ||
        zwrd_grid_sample(&grid, 6.5, -14.0, &untreated) != ZCONTRACT_OK) {
        return 1;
    }

    uint64_t digest = 0;
    if (zwrd_grid_digest(&grid, &digest) != ZCONTRACT_OK) return 1;

    printf("zwinterroad cleared=%.1fkg salt=%.1fg\n"
           "treated:   class=%s mu=%.3f wet=%.3f rough=%.3f freeze=%.2fC\n"
           "untreated: class=%s mu=%.3f snow=%.3f rough=%.3f freeze=%.2fC\n"
           "digest=%016" PRIx64 "\n",
           cleared, total_salt,
           zwrd_surface_class_name(treated.dominant_class), treated.mu_peak,
           treated.wetness, treated.roughness, treated.freeze_point_c,
           zwrd_surface_class_name(untreated.dominant_class), untreated.mu_peak,
           untreated.snow_cover, untreated.roughness, untreated.freeze_point_c, digest);
    return 0;
}
