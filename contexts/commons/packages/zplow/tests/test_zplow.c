/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#undef NDEBUG
#include "zplow/zplow.h"

#include <assert.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

static struct zplw_pose make_pose(double x, double v)
{
    return (struct zplw_pose){
        .vehicle_x_m = x, .vehicle_y_m = 0.0, .vehicle_z_m = 0.0,
        .heading_rad = 0.0, .forward_speed_m_s = v, .lateral_speed_m_s = 0.0,
        .road_height_l_m = 0.0, .road_height_c_m = 0.0, .road_height_r_m = 0.0
    };
}

static void test_hydraulics_and_cylinders(void)
{
    assert(strcmp(ZPLW_NODE_BLADE_PIVOT, "Blade_Pivot") == 0);
    assert(strcmp(ZPLW_NODE_BLADE_LIFT, "Blade_Lift") == 0);
    assert(strcmp(ZPLW_NODE_BLADE_ANGLE, "Blade_Angle") == 0);
    assert(strcmp(ZPLW_NODE_HYDRAULIC_L, "Hydraulic_L") == 0);
    assert(strcmp(ZPLW_NODE_HYDRAULIC_R, "Hydraulic_R") == 0);

    struct zplw_config cfg = zplw_default_config();
    assert(zplw_validate_config(&cfg) == ZCONTRACT_OK);
    struct zplw_state st = {0};
    assert(zplw_init(&cfg, &st) == ZCONTRACT_OK);
    assert(st.mode == ZPLW_MODE_STOWED);
    assert(fabs(st.lift_m - cfg.max_lift_m) < 1e-9);

    double hl = 0.0, hr = 0.0;
    assert(zplw_cylinder_lengths(&cfg, 0.5, &hl, &hr) == ZCONTRACT_OK);
    assert(hl > cfg.cyl_base_len_m && hr < cfg.cyl_base_len_m);
    assert(fabs((hl + hr) - 2.0 * cfg.cyl_base_len_m) < 1e-12);

    /* Lower into float mode and angle right +30 deg. */
    struct zplw_command cmd = {
        .mode = ZPLW_MODE_FLOAT,
        .target_lift_m = 0.0,
        .target_angle_rad = 30.0 * 0.017453292519943295,
        .downforce_frac = 0.0
    };
    struct zplw_pose pose = make_pose(0.0, 6.0);
    for (int i = 0; i < 120; ++i) {
        pose.vehicle_x_m += 6.0 * 0.02;
        assert(zplw_step(&cfg, &pose, &cmd, 0.02, &st) == ZCONTRACT_OK);
    }
    assert(st.lift_m < 1e-6);
    assert(fabs(st.angle_rad - cmd.target_angle_rad) < 1e-4);
    assert(st.hydraulic_l_m > st.hydraulic_r_m + 0.25);
    assert(st.contact_normal_n > cfg.mass_kg * cfg.gravity_m_s2 * 0.95);
    assert(st.downforce_n == 0.0);
    assert(st.footprint.active_cut);
    assert(st.footprint.swept_area_m2 > 0.25);
}

static void test_down_pressure_vs_float(void)
{
    struct zplw_config cfg = zplw_default_config();
    struct zplw_state s_flt = {0}, s_dp = {0};
    assert(zplw_init(&cfg, &s_flt) == ZCONTRACT_OK);
    assert(zplw_init(&cfg, &s_dp) == ZCONTRACT_OK);
    s_flt.lift_m = 0.0;
    s_dp.lift_m = 0.0;

    struct zplw_pose pose = make_pose(10.0, 5.0);
    struct zplw_command c_flt = { .mode = ZPLW_MODE_FLOAT };
    struct zplw_command c_dp = {
        .mode = ZPLW_MODE_DOWN_PRESSURE, .downforce_frac = 0.85
    };
    assert(zplw_step(&cfg, &pose, &c_flt, 0.02, &s_flt) == ZCONTRACT_OK);
    assert(zplw_step(&cfg, &pose, &c_dp, 0.02, &s_dp) == ZCONTRACT_OK);

    assert(s_dp.downforce_n > 9000.0);
    assert(s_dp.contact_normal_n > s_flt.contact_normal_n + 9000.0);
    assert(s_dp.scrape_drag_n > s_flt.scrape_drag_n + 1500.0);
    assert(s_dp.pressure_lift_pa > s_flt.pressure_lift_pa + 1.0e6);
    /* Hitch vertical reaction: ~0 in float, +downforce_n upward in down-pressure. */
    assert(fabs(s_flt.wrench.fz_n) < 1.0);
    assert(s_dp.wrench.fz_n > 9000.0);

    /* Stowed blade hangs downward on hitch (-blade_weight). */
    struct zplw_state s_stow = {0};
    assert(zplw_init(&cfg, &s_stow) == ZCONTRACT_OK);
    struct zplw_command c_stow = {
        .mode = ZPLW_MODE_STOWED, .target_lift_m = cfg.max_lift_m
    };
    assert(zplw_step(&cfg, &pose, &c_stow, 0.02, &s_stow) == ZCONTRACT_OK);
    assert(fabs(s_stow.wrench.fz_n + cfg.mass_kg * cfg.gravity_m_s2) < 1.0);
}

static void test_trip_edge_safety_and_recovery(void)
{
    struct zplw_config cfg = zplw_default_config();
    struct zplw_state st = {0};
    assert(zplw_init(&cfg, &st) == ZCONTRACT_OK);
    st.lift_m = 0.0;

    struct zplw_pose pose = make_pose(0.0, 7.0);
    struct zplw_command cmd = {
        .mode = ZPLW_MODE_FLOAT,
        .obstacle_force_n = 55000.0 /* Hard hidden manhole strike */
    };
    for (int i = 0; i < 6; ++i) {
        pose.vehicle_x_m += 7.0 * 0.01;
        assert(zplw_step(&cfg, &pose, &cmd, 0.01, &st) == ZCONTRACT_OK);
    }
    assert(st.tripped);
    assert(st.trip_angle_rad > 0.08);
    assert(st.transmitted_shock_n < 40000.0);

    /* After clearing obstacle, torsional spring resets trip-edge to 0. */
    cmd.obstacle_force_n = 0.0;
    for (int i = 0; i < 150; ++i) {
        pose.vehicle_x_m += 7.0 * 0.02;
        assert(zplw_step(&cfg, &pose, &cmd, 0.02, &st) == ZCONTRACT_OK);
    }
    assert(!st.tripped);
    assert(st.trip_angle_rad < 1e-4);
}

static void test_wrench_and_determinism(void)
{
    struct zplw_config cfg = zplw_default_config();
    struct zplw_state s1 = {0}, s2 = {0};
    assert(zplw_init(&cfg, &s1) == ZCONTRACT_OK);
    assert(zplw_init(&cfg, &s2) == ZCONTRACT_OK);
    s1.lift_m = 0.0;
    s2.lift_m = 0.0;

    struct zplw_command cmd = {
        .mode = ZPLW_MODE_FLOAT,
        .target_angle_rad = 0.45,
        .snow = { .drag_n = 8500.0, .side_n = 2100.0, .lift_n = 400.0, .cop_offset_m = 0.2 }
    };
    struct zplw_pose p = make_pose(0.0, 8.0);
    for (int i = 0; i < 50; ++i) {
        p.vehicle_x_m += 8.0 * 0.02;
        assert(zplw_step(&cfg, &p, &cmd, 0.02, &s1) == ZCONTRACT_OK);
        assert(zplw_step(&cfg, &p, &cmd, 0.02, &s2) == ZCONTRACT_OK);
    }
    assert(s1.wrench.fx_n < -9000.0);
    assert(s1.wrench.fy_n > 2000.0);
    /* Drag on left side (cop_offset_m > 0) adds positive CCW yaw (+cop * drag). */
    double expected_yaw = cfg.blade_offset_x_m * s1.wrench.fy_n
                        + cmd.snow.cop_offset_m * cmd.snow.drag_n;
    assert(fabs(s1.wrench.yaw_nm - expected_yaw) < 1e-6);
    assert(s1.wrench.yaw_nm > cfg.blade_offset_x_m * s1.wrench.fy_n + 1500.0);
    assert(zplw_digest(&s1) == zplw_digest(&s2));
    assert(zplw_digest(&s1) != 0);

    /* Reject out-of-range angle > 35 deg without mutating state. */
    uint64_t before = zplw_digest(&s1);
    cmd.target_angle_rad = 1.2;
    assert(zplw_step(&cfg, &p, &cmd, 0.02, &s1) == ZCONTRACT_OUT_OF_RANGE);
    assert(zplw_digest(&s1) == before);
}

int main(void)
{
    test_hydraulics_and_cylinders();
    test_down_pressure_vs_float();
    test_trip_edge_safety_and_recovery();
    test_wrench_and_determinism();
    printf("zplow tests PASS\n");
    return 0;
}
