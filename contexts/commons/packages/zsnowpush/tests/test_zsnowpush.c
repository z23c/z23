/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#undef NDEBUG
#include "zsnowpush/zsnowpush.h"

#include <assert.h>
#include <math.h>
#include <stdio.h>

enum {
    TEST_W = 1080, /* 540 m corridor at 0.5 m cell resolution */
    TEST_H = 20
};

static struct zsnf_cell g_corridor[TEST_W * TEST_H];
static struct zsnf_cell g_small_a[120 * 20];
static struct zsnf_cell g_small_b[120 * 20];

static void test_500m_plowing_conservation_and_windrow(void)
{
    struct zsnf_config fcfg = zsnf_default_config(TEST_W, TEST_H, 0.5);
    struct zsnf_field field = {0};
    assert(zsnf_init(&fcfg, g_corridor, TEST_W * TEST_H, &field) == ZCONTRACT_OK);
    /* Road lane occupies Y in [3.5 m, 6.5 m] (rows 7..13); curb bank is rows 0..7. */
    assert(zsnf_mark_road_band(&field, 20, 7, TEST_W - 20, 13, ZSNF_CELL_ROAD) == ZCONTRACT_OK);
    assert(zsnf_mark_road_band(&field, 0, 0, TEST_W, 7, ZSNF_CELL_CURB) == ZCONTRACT_OK);
    assert(zsnf_fill_uniform(&field, 0.22, 180.0, -4.0, 0.0) == ZCONTRACT_OK);

    struct zplw_config pcfg = zplw_default_config();
    struct zplw_state plow = {0};
    assert(zplw_init(&pcfg, &plow) == ZCONTRACT_OK);
    plow.lift_m = 0.0;
    plow.angle_rad = 28.0 * 0.017453292519943295;

    struct zsnp_config scfg = zsnp_default_config();
    struct zsnp_solver solver = {0};
    assert(zsnp_init(&scfg, &solver) == ZCONTRACT_OK);

    double speed = 8.0; /* m/s */
    double dt = 0.05;   /* 0.4 m travel per tick -> 1300 ticks = 520 m! */
    struct zplw_pose pose = {
        .vehicle_x_m = 4.0, .vehicle_y_m = 5.0, .vehicle_z_m = 0.0,
        .heading_rad = 0.0, .forward_speed_m_s = speed
    };
    struct zplw_command cmd = {
        .mode = ZPLW_MODE_FLOAT,
        .target_angle_rad = 28.0 * 0.017453292519943295
    };
    zwx_conditions wx = { .cloud_cover = 1.0, .snow_rate_mm_h = 10.0, .barometric_hpa = 1008.0 };
    zsc_environment env = {
        .surface_normal = { 0.0, 1.0, 0.0 },
        .wind_mps = { 2.0, 0.0, 0.0 },
        .temp_c = -4.0, .solar_w_m2 = 10.0, .shelter = 0.0
    };

    double max_drag = 0.0;
    double max_err_step = 0.0;
    double peak_hardening = 1.0;
    for (int step = 0; step < 1300; ++step) {
        pose.vehicle_x_m += speed * dt;
        assert(zplw_step(&pcfg, &pose, &cmd, dt, &plow) == ZCONTRACT_OK);

        struct zsnp_reaction rx = {0};
        assert(zsnp_step(&scfg, &plow, speed, dt, &field, &solver, &rx) == ZCONTRACT_OK);
        cmd.snow = zsnp_to_plow_resistance(&rx);
        if (rx.drag_n > max_drag) max_drag = rx.drag_n;
        if (rx.mpm_hardening > peak_hardening) peak_hardening = rx.mpm_hardening;
        if (rx.drag_n > 100.0 && rx.cop_offset_m > 0.0) {
            double expected_yaw = rx.side_n * 1.15 + rx.cop_offset_m * rx.drag_n;
            assert(fabs(rx.yaw_nm - expected_yaw) < 1e-6);
        }

        /* Periodically add real zsnowcover snowfall mid-run. */
        if (step == 400 || step == 900)
            assert(zsnf_step_weather(&field, &wx, &env, 60.0) == ZCONTRACT_OK);

        double err = zsnp_conservation_error_kg(&field, &solver);
        if (err > max_err_step) max_err_step = err;
        assert(err < 1.0e-6);
    }

    /* Flush remaining moldboard carry onto the field and verify exact ledger balance. */
    assert(zsnp_flush_carry(&scfg, &plow, &field, &solver) == ZCONTRACT_OK);
    double final_err = zsnf_conservation_error_kg(&field);
    assert(final_err < 1.0e-6);
    assert(max_err_step < 1.0e-6);

    /* Verify > 520 m traveled, wet asphalt exposed, and realistic windrow formed. */
    assert(pose.vehicle_x_m >= 523.9);
    struct zsnf_stats stats = {0};
    assert(zsnf_compute_stats(&field, &stats) == ZCONTRACT_OK);
    assert(stats.exposed_road_fraction > 0.94);
    assert(stats.max_depth_m > 0.45);
    assert(max_drag > 1500.0);
    assert(solver.total_avalanche_kg > 100.0);
    assert(peak_hardening > 1.05);
    assert(solver.mpm_hardening > 1.0);
}

static void test_repose_avalanche_and_determinism(void)
{
    struct zsnf_config fcfg = zsnf_default_config(120, 20, 0.5);
    struct zsnf_field fa = {0}, fb = {0};
    assert(zsnf_init(&fcfg, g_small_a, 120 * 20, &fa) == ZCONTRACT_OK);
    assert(zsnf_init(&fcfg, g_small_b, 120 * 20, &fb) == ZCONTRACT_OK);
    assert(zsnf_fill_uniform(&fa, 0.18, 190.0, -3.5, 0.0) == ZCONTRACT_OK);
    assert(zsnf_fill_uniform(&fb, 0.18, 190.0, -3.5, 0.0) == ZCONTRACT_OK);

    /* Build a tall artificial snow spire and confirm avalanche relaxes it conservatively. */
    assert(zsnf_deposit_mass(&fa, 60, 10, 400.0, 220.0, -3.0, 0.0, 0.2) == ZCONTRACT_OK);
    fa.ledger.initial_mass_kg += 400.0;
    double peak_before = zsnf_cell_const(&fa, 60, 10)->depth_m;

    struct zsnp_config scfg = zsnp_default_config();
    scfg.repose_iterations = 8;
    double moved = 0.0;
    assert(zsnp_relax_region(&scfg, &fa, 52, 4, 68, 16, &moved) == ZCONTRACT_OK);
    assert(moved > 50.0);
    assert(zsnf_cell_const(&fa, 60, 10)->depth_m < peak_before - 0.5);
    assert(zsnf_recompute_mass(&fa) == ZCONTRACT_OK);
    assert(zsnf_conservation_error_kg(&fa) < 1.0e-9);

    /* Determinism check across two identical plowing runs. */
    assert(zsnf_fill_uniform(&fa, 0.18, 190.0, -3.5, 0.0) == ZCONTRACT_OK);
    struct zplw_config pcfg = zplw_default_config();
    struct zplw_state pa = {0}, pb = {0};
    assert(zplw_init(&pcfg, &pa) == ZCONTRACT_OK);
    assert(zplw_init(&pcfg, &pb) == ZCONTRACT_OK);
    pa.lift_m = pb.lift_m = 0.0;

    struct zsnp_solver sa = {0}, sb = {0};
    assert(zsnp_init(&scfg, &sa) == ZCONTRACT_OK);
    assert(zsnp_init(&scfg, &sb) == ZCONTRACT_OK);

    struct zplw_pose pose = { .vehicle_x_m = 2.0, .vehicle_y_m = 5.0, .forward_speed_m_s = 6.0 };
    struct zplw_command cmd = { .mode = ZPLW_MODE_FLOAT, .target_angle_rad = 0.45 };
    for (int i = 0; i < 80; ++i) {
        pose.vehicle_x_m += 0.3;
        assert(zplw_step(&pcfg, &pose, &cmd, 0.05, &pa) == ZCONTRACT_OK);
        assert(zplw_step(&pcfg, &pose, &cmd, 0.05, &pb) == ZCONTRACT_OK);
        assert(zsnp_step(&scfg, &pa, 6.0, 0.05, &fa, &sa, NULL) == ZCONTRACT_OK);
        assert(zsnp_step(&scfg, &pb, 6.0, 0.05, &fb, &sb, NULL) == ZCONTRACT_OK);
    }
    assert(zsnp_digest(&sa) == zsnp_digest(&sb));
    assert(zsnf_digest(&fa) == zsnf_digest(&fb));
}

static void test_straight_bulldoze_and_validation(void)
{
    struct zsnf_config fcfg = zsnf_default_config(60, 24, 0.5);
    struct zsnf_field field = {0};
    assert(zsnf_init(&fcfg, g_small_a, 60 * 24, &field) == ZCONTRACT_OK);
    assert(zsnf_fill_uniform(&field, 0.25, 220.0, -5.0, 0.0) == ZCONTRACT_OK);

    struct zplw_config pcfg = zplw_default_config();
    struct zplw_state plow = {0};
    assert(zplw_init(&pcfg, &plow) == ZCONTRACT_OK);
    plow.lift_m = 0.0;
    /* 0.03 rad is in [0.02, 0.05): zplow sets lateral cast_dir, zsnowpush uses straight mode. */
    plow.angle_rad = 0.03;

    struct zsnp_config scfg = zsnp_default_config();
    struct zsnp_solver solver = {0};
    assert(zsnp_init(&scfg, &solver) == ZCONTRACT_OK);

    struct zplw_pose pose = { .vehicle_x_m = 2.0, .vehicle_y_m = 6.0, .forward_speed_m_s = 6.0 };
    struct zplw_command cmd = { .mode = ZPLW_MODE_FLOAT, .target_angle_rad = 0.03 };
    for (int i = 0; i < 40; ++i) {
        pose.vehicle_x_m += 0.3;
        assert(zplw_step(&pcfg, &pose, &cmd, 0.05, &plow) == ZCONTRACT_OK);
        assert(zsnp_step(&scfg, &plow, 6.0, 0.05, &field, &solver, NULL) == ZCONTRACT_OK);
    }
    /* Both left (+Y, y ~ 8 m) and right (-Y, y ~ 4 m) banks accumulate snow symmetrically. */
    double left_max = 0.0, right_max = 0.0;
    for (uint32_t x = 14; x < 34; ++x) {
        double dl = zsnf_cell_const(&field, x, 16)->depth_m;
        double dr = zsnf_cell_const(&field, x, 7)->depth_m;
        if (dl > left_max) left_max = dl;
        if (dr > right_max) right_max = dr;
    }
    assert(left_max > 0.30 && right_max > 0.30);
    assert(zsnp_conservation_error_kg(&field, &solver) < 1.0e-6);

    /* Reject uninitialized field and non-finite plow state cleanly. */
    struct zsnf_field bad_field = {0};
    assert(zsnp_step(&scfg, &plow, 6.0, 0.05, &bad_field, &solver, NULL) == ZCONTRACT_INVALID_ARG);
    assert(zsnp_relax_region(&scfg, &bad_field, 0, 0, 1, 1, NULL) == ZCONTRACT_INVALID_ARG);
    assert(zsnp_flush_carry(&scfg, &plow, &bad_field, &solver) == ZCONTRACT_INVALID_ARG);

    struct zplw_state bad_plow = plow;
    bad_plow.angle_rad = NAN;
    assert(zsnp_step(&scfg, &bad_plow, 6.0, 0.05, &field, &solver, NULL) == ZCONTRACT_OUT_OF_RANGE);
    assert(zsnp_flush_carry(&scfg, &bad_plow, &field, &solver) == ZCONTRACT_OUT_OF_RANGE);
}

int main(void)
{
    test_500m_plowing_conservation_and_windrow();
    test_repose_avalanche_and_determinism();
    test_straight_bulldoze_and_validation();
    printf("zsnowpush tests PASS\n");
    return 0;
}
