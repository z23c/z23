/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#undef NDEBUG
#include "zwinterroad/zwinterroad.h"
#include <assert.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

static void test_nacl_eutectic_curve(void)
{
    double t0 = 9.0, t10 = 9.0, t20 = 9.0, teut = 9.0, tsat = 9.0;
    assert(zwrd_nacl_freezing_point_c(-0.1, &t0) == ZCONTRACT_INVALID_ARG);
    assert(zwrd_nacl_freezing_point_c(0.0, &t0) == ZCONTRACT_OK);
    assert(zwrd_nacl_freezing_point_c(0.10, &t10) == ZCONTRACT_OK);
    assert(zwrd_nacl_freezing_point_c(0.20, &t20) == ZCONTRACT_OK);
    assert(zwrd_nacl_freezing_point_c(0.233, &teut) == ZCONTRACT_OK);
    assert(zwrd_nacl_freezing_point_c(0.35, &tsat) == ZCONTRACT_OK);

    assert(fabs(t0) < 1e-12);
    assert(t10 < -6.0 && t10 > -7.5);
    assert(t20 < -15.0 && t20 > -18.5);
    assert(fabs(teut - (-21.1)) < 0.25);
    assert(fabs(tsat - teut) < 1e-12);
}

static void test_melting_drainage_and_black_ice_refreeze(void)
{
    struct zwrd_cell c;
    assert(zwrd_cell_init(&c, -3.5, 4.0, 0.005) == ZCONTRACT_OK);
    c.salt_g_m2 = 90.0;

    /* At -3.5 C with brine, freezing point is well below -3.5 C so snow melts to slush/water. */
    struct zwrd_env melt_env = {
        .air_temp_c = -3.0, .road_subbase_temp_c = -2.0,
        .snowfall_rate_kg_m2_s = 0.0, .solar_w_m2 = 0.0,
        .wind_mps = 2.0, .traffic_heat_w_m2 = 15.0
    };
    for (int i = 0; i < 30; ++i) {
        assert(zwrd_cell_step(&c, &melt_env, 30.0) == ZCONTRACT_OK);
    }
    assert(c.snow_kg_m2 < 4.0);
    assert(c.slush_kg_m2 + c.water_kg_m2 > 0.1);

    struct zwrd_surface_params wet_p;
    assert(zwrd_cell_eval_surface(&c, &wet_p) == ZCONTRACT_OK);
    assert(wet_p.wetness > 0.1);
    assert(wet_p.freeze_point_c < -1.0);

    /* Sudden Arctic cold snap (-24 C, below NaCl eutectic): liquid refreezes into black ice! */
    c.water_kg_m2 = 1.6;
    c.salt_g_m2 = 8.0;
    struct zwrd_env snap_env = {
        .air_temp_c = -24.0, .road_subbase_temp_c = -18.0,
        .snowfall_rate_kg_m2_s = 0.0, .solar_w_m2 = 0.0,
        .wind_mps = 8.0, .traffic_heat_w_m2 = 0.0
    };
    for (int i = 0; i < 60; ++i) {
        assert(zwrd_cell_step(&c, &snap_env, 30.0) == ZCONTRACT_OK);
    }
    assert(c.black_ice_kg_m2 > 0.6);

    struct zwrd_surface_params ice_p;
    assert(zwrd_cell_eval_surface(&c, &ice_p) == ZCONTRACT_OK);
    assert(ice_p.black_ice_fraction > 0.4);
    assert(ice_p.mu_peak < 0.30);
    assert(ice_p.roughness < 0.35f);
    assert(ice_p.puddle_reflectivity > 0.4f);
}

static void test_spreader_fan_and_grid_golden(void)
{
    struct zwrd_grid grid;
    assert(zwrd_grid_init(&grid, 8, 8, -8.0, -16.0, 2.0, -5.0, 6.0) == ZCONTRACT_OK);
    assert(zwrd_grid_sample(&grid, 50.0, 50.0, &(struct zwrd_surface_params){0}) == ZCONTRACT_OUT_OF_RANGE);

    struct zwrd_spreader_cmd cmd = {
        .world_x = 0.0, .world_z = -10.0, .heading_rad = 0.0,
        .speed_mps = 5.0, .flow_rate_g_s = 500.0,
        .spread_width_m = 8.0, .fan_angle_deg = 120.0,
        .spinner_rpm = 500.0, .dt_s = 1.0
    };
    double deposited = 0.0;
    assert(zwrd_grid_apply_spreader(&grid, &cmd, &deposited) == ZCONTRACT_OK);
    assert(fabs(deposited - 500.0) < 1e-6);

    /* Center-rear cell behind spreader receives salt; ahead of spreader stays untreated. */
    struct zwrd_surface_params rear_p, front_p;
    assert(zwrd_grid_sample(&grid, 0.5, -8.5, &rear_p) == ZCONTRACT_OK);
    assert(zwrd_grid_sample(&grid, 0.5, -13.5, &front_p) == ZCONTRACT_OK);
    assert(rear_p.brine_mass_frac > 0.05);
    assert(front_p.brine_mass_frac == 0.0);

    struct zwrd_env env = {
        .air_temp_c = -4.0, .road_subbase_temp_c = -2.0,
        .snowfall_rate_kg_m2_s = 0.0002, .solar_w_m2 = 15.0,
        .wind_mps = 3.0, .traffic_heat_w_m2 = 10.0
    };
    for (int i = 0; i < 6; ++i) {
        assert(zwrd_grid_step(&grid, &env, 60.0) == ZCONTRACT_OK);
    }

    uint64_t digest = 0;
    assert(zwrd_grid_digest(&grid, &digest) == ZCONTRACT_OK);
    printf("zwinterroad golden digest: %016" PRIx64 "\n", digest);
    assert(digest == 0x02a469e2c0a0acafULL);
}

static void test_phase_transfer_bounds_and_validation(void)
{
    /* Melting black ice into nearly saturated water must stay within [0, 500]. */
    struct zwrd_cell c;
    assert(zwrd_cell_init(&c, 15.0, 0.0, 0.0) == ZCONTRACT_OK);
    c.water_kg_m2 = 499.0;
    c.black_ice_kg_m2 = 10.0;
    c.salt_g_m2 = 100.0;
    struct zwrd_env warm = {
        .air_temp_c = 25.0, .road_subbase_temp_c = 20.0,
        .snowfall_rate_kg_m2_s = 0.0, .solar_w_m2 = 400.0,
        .wind_mps = 4.0, .traffic_heat_w_m2 = 100.0
    };
    assert(zwrd_cell_step(&c, &warm, 3600.0) == ZCONTRACT_OK);
    assert(c.water_kg_m2 >= 0.0 && c.water_kg_m2 <= 500.0);
    assert(c.black_ice_kg_m2 >= 0.0 && c.black_ice_kg_m2 <= 500.0);
    assert(zwrd_cell_step(&c, &warm, 60.0) == ZCONTRACT_OK);
    struct zwrd_surface_params sp;
    assert(zwrd_cell_eval_surface(&c, &sp) == ZCONTRACT_OK);

    /* Refreezing water into nearly saturated black ice must also stay within [0, 500]. */
    assert(zwrd_cell_init(&c, -30.0, 0.0, 0.0) == ZCONTRACT_OK);
    c.black_ice_kg_m2 = 499.0;
    c.water_kg_m2 = 10.0;
    struct zwrd_env cold = {
        .air_temp_c = -35.0, .road_subbase_temp_c = -25.0,
        .snowfall_rate_kg_m2_s = 0.0, .solar_w_m2 = 0.0,
        .wind_mps = 10.0, .traffic_heat_w_m2 = 0.0
    };
    assert(zwrd_cell_step(&c, &cold, 3600.0) == ZCONTRACT_OK);
    assert(c.black_ice_kg_m2 <= 500.0);
    assert(zwrd_cell_eval_surface(&c, &sp) == ZCONTRACT_OK);

    /* Spreader and plow must reject invalid touched cells without mutating. */
    struct zwrd_grid grid;
    assert(zwrd_grid_init(&grid, 4, 4, -4.0, -8.0, 2.0, -4.0, 5.0) == ZCONTRACT_OK);
    grid.cells[0].snow_kg_m2 = NAN;
    double cleared = 0.0;
    assert(zwrd_grid_plow_clear(&grid, 0.0, -4.0, 0.0, 10.0, 10.0, 0.8, &cleared) == ZCONTRACT_INVALID_ARG);
    assert(grid.cells[1].snow_kg_m2 == 5.0);

    struct zwrd_spreader_cmd cmd = {
        .world_x = 0.0, .world_z = -9.0, .heading_rad = 0.0,
        .speed_mps = 5.0, .flow_rate_g_s = 300.0,
        .spread_width_m = 10.0, .fan_angle_deg = 160.0,
        .spinner_rpm = 500.0, .dt_s = 1.0
    };
    double salt_g = 0.0;
    assert(zwrd_grid_apply_spreader(&grid, &cmd, &salt_g) == ZCONTRACT_INVALID_ARG);

    /* Huge finite doubles in digest must not trigger llround overflow UB. */
    assert(zwrd_grid_init(&grid, 2, 2, 1.0e100, -1.0e100, 2.0, -2.0, 1.0) == ZCONTRACT_OK);
    uint64_t digest = 0;
    assert(zwrd_grid_digest(&grid, &digest) == ZCONTRACT_OK);
}

int main(void)
{
    test_nacl_eutectic_curve();
    test_melting_drainage_and_black_ice_refreeze();
    test_spreader_fan_and_grid_golden();
    test_phase_transfer_bounds_and_validation();
    puts("test_zwinterroad: PASS");
    return 0;
}
