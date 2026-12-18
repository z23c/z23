/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#undef NDEBUG
#include "zcabin/zcabin.h"

#include <assert.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

static zcab_input make_cruise_input(void)
{
    zcab_input in;
    memset(&in, 0, sizeof in);
    in.steer_norm = 0.25;
    in.speed_mps = 14.0;
    in.engine_rpm = 1750.0;
    in.hydraulic_demand = 0.65;
    in.blade_height_m = 0.04;
    in.blade_angle_rad = 0.42;
    in.blade_float = 1;
    in.salt_kg = 3200.0;
    in.road_bump_m = 0.08;
    in.accel_long_mps2 = -2.2;
    in.accel_lat_mps2 = 1.4;
    in.plow_impact = 0.0;
    in.head_yaw_rad = -0.18;
    in.head_pitch_rad = -0.05;
    return in;
}

static void test_fail_closed(void)
{
    zcab_state cab;
    zcab_config cfg;
    zcab_gauges g;
    zcab_pose p;
    zcab_mirror_frustum mf;
    zcab_input in = make_cruise_input();
    uint64_t digest = 0;

    memset(&cab, 0, sizeof cab);
    assert(zcab_default_config(NULL) == ZCONTRACT_INVALID_ARG);
    assert(zcab_init(NULL, NULL) == ZCONTRACT_INVALID_ARG);
    assert(zcab_step(&cab, &in, 0.016) == ZCONTRACT_STALE_HANDLE);
    assert(zcab_read_gauges(&cab, &g) == ZCONTRACT_STALE_HANDLE);
    assert(zcab_digest(&cab, &digest) == ZCONTRACT_STALE_HANDLE);

    assert(zcab_default_config(&cfg) == ZCONTRACT_OK);
    cfg.tach_redline_rpm = cfg.tach_max_rpm + 10.0;
    assert(zcab_init(&cab, &cfg) == ZCONTRACT_OUT_OF_RANGE);

    assert(zcab_init(&cab, NULL) == ZCONTRACT_OK);
    assert(zcab_set_switch(&cab, 0u, true) == ZCONTRACT_OUT_OF_RANGE);
    assert(zcab_set_switch(&cab, ZCAB_SW_HEADLIGHTS | ZCAB_SW_WIPERS, true) ==
           ZCONTRACT_OUT_OF_RANGE);
    assert(zcab_set_wiper_mode(&cab, (zcab_wiper_mode)9) == ZCONTRACT_OUT_OF_RANGE);
    assert(zcab_set_defrost_level(&cab, 1.5) == ZCONTRACT_OUT_OF_RANGE);
    assert(zcab_set_defrost_level(&cab, NAN) == ZCONTRACT_INVALID_ARG);
    assert(zcab_set_mirror_adjust(&cab, (zcab_mirror_id)2, 0.0, 0.0) ==
           ZCONTRACT_OUT_OF_RANGE);
    assert(zcab_set_mirror_adjust(&cab, ZCAB_MIRROR_LEFT, 1.0, 0.0) ==
           ZCONTRACT_OUT_OF_RANGE);

    zcab_state snap = cab;
    in.steer_norm = 1.5;
    assert(zcab_step(&cab, &in, 0.016) == ZCONTRACT_OUT_OF_RANGE);
    assert(memcmp(&cab, &snap, sizeof cab) == 0);

    in = make_cruise_input();
    assert(zcab_step(&cab, &in, 0.0) == ZCONTRACT_OUT_OF_RANGE);
    assert(zcab_step(&cab, &in, -0.01) == ZCONTRACT_OUT_OF_RANGE);
    assert(zcab_sample_node_pose(&cab, ZCAB_NODE_CAMERA_CABIN, 1.2, &p) ==
           ZCONTRACT_OUT_OF_RANGE);
    assert(zcab_compute_mirror_frustum(&cab, ZCAB_MIRROR_RIGHT, -0.1, &mf) ==
           ZCONTRACT_OUT_OF_RANGE);
}

static void test_switches_and_gauges(void)
{
    zcab_state cab;
    zcab_gauges g;
    zcab_input in = make_cruise_input();

    assert(zcab_init(&cab, NULL) == ZCONTRACT_OK);
    assert(zcab_set_switch(&cab, ZCAB_SW_HIGH_BEAM, true) == ZCONTRACT_OK);
    assert(zcab_read_gauges(&cab, &g) == ZCONTRACT_OK);
    assert((g.switches & ZCAB_SW_HEADLIGHTS) != 0u);
    assert((g.switches & ZCAB_SW_HIGH_BEAM) != 0u);

    assert(zcab_set_switch(&cab, ZCAB_SW_HEADLIGHTS, false) == ZCONTRACT_OK);
    assert(zcab_read_gauges(&cab, &g) == ZCONTRACT_OK);
    assert((g.switches & ZCAB_SW_HIGH_BEAM) == 0u);

    assert(zcab_toggle_switch(&cab, ZCAB_SW_AMBER_BEACON) == ZCONTRACT_OK);
    assert(zcab_set_wiper_mode(&cab, ZCAB_WIPER_HIGH) == ZCONTRACT_OK);
    assert(zcab_set_defrost_level(&cab, 0.85) == ZCONTRACT_OK);

    double max_beacon = 0.0;
    for (int i = 0; i < 120; ++i) {
        assert(zcab_step(&cab, &in, 1.0 / 60.0) == ZCONTRACT_OK);
        assert(zcab_read_gauges(&cab, &g) == ZCONTRACT_OK);
        if (g.beacon_intensity > max_beacon) max_beacon = g.beacon_intensity;
    }
    assert(max_beacon > 0.95);
    assert(g.steering_wheel_rad > 3.5 && g.steering_wheel_rad < 4.1);
    assert(fabs(g.speed_mps - 14.0) < 0.05);
    assert(g.speed_mph > 31.0 && g.speed_mph < 31.6);
    assert(fabs(g.tach_rpm - 1750.0) < 1.0);
    assert(g.hydraulic_psi > 2200.0 && g.hydraulic_psi <= 3000.0);
    assert((g.lamps & ZCAB_LAMP_BLADE_DOWN) != 0u);
    assert((g.lamps & ZCAB_LAMP_BLADE_FLOAT) != 0u);
    assert((g.lamps & ZCAB_LAMP_LOW_SALT) == 0u);

    in.salt_kg = 200.0;
    in.engine_rpm = 2650.0;
    for (int i = 0; i < 120; ++i)
        assert(zcab_step(&cab, &in, 1.0 / 60.0) == ZCONTRACT_OK);
    assert(zcab_read_gauges(&cab, &g) == ZCONTRACT_OK);
    assert((g.lamps & ZCAB_LAMP_LOW_SALT) != 0u);
    assert((g.lamps & ZCAB_LAMP_ENGINE_REDLINE) != 0u);
}

static void test_pose_and_mirrors(void)
{
    zcab_state cab;
    zcab_input in = make_cruise_input();
    zcab_pose seat0, seat_mid, seat1, cam, wheel;
    zcab_mirror_frustum left_f, right_f;

    assert(zcab_init(&cab, NULL) == ZCONTRACT_OK);
    assert(strcmp(zcab_node_name(ZCAB_NODE_STEERING_WHEEL), "Steering_Wheel") == 0);
    assert(strcmp(zcab_node_name(ZCAB_NODE_DRIVER_SEAT), "Driver_Seat") == 0);
    assert(strcmp(zcab_node_name(ZCAB_NODE_CAMERA_CABIN), "Camera_Cabin") == 0);

    in.plow_impact = 0.85;
    assert(zcab_step(&cab, &in, 1.0 / 60.0) == ZCONTRACT_OK);
    in.plow_impact = 0.0;
    for (int i = 0; i < 6; ++i)
        assert(zcab_step(&cab, &in, 1.0 / 60.0) == ZCONTRACT_OK);

    assert(zcab_sample_node_pose(&cab, ZCAB_NODE_DRIVER_SEAT, 0.0, &seat0) == ZCONTRACT_OK);
    assert(zcab_sample_node_pose(&cab, ZCAB_NODE_DRIVER_SEAT, 0.5, &seat_mid) == ZCONTRACT_OK);
    assert(zcab_sample_node_pose(&cab, ZCAB_NODE_DRIVER_SEAT, 1.0, &seat1) == ZCONTRACT_OK);
    assert(fabs(seat_mid.pos.y - 0.5 * (seat0.pos.y + seat1.pos.y)) < 1e-9);
    assert(zcontract_si_quat_unit(seat1.rot));

    assert(zcab_sample_node_pose(&cab, ZCAB_NODE_CAMERA_CABIN, 1.0, &cam) == ZCONTRACT_OK);
    assert(cam.pos.y > seat1.pos.y + 0.5);
    assert(zcontract_si_quat_unit(cam.rot));

    assert(zcab_sample_node_pose(&cab, ZCAB_NODE_STEERING_WHEEL, 1.0, &wheel) == ZCONTRACT_OK);
    assert(zcontract_si_quat_unit(wheel.rot));

    assert(zcab_set_mirror_adjust(&cab, ZCAB_MIRROR_LEFT, 0.08, -0.04) == ZCONTRACT_OK);
    assert(zcab_compute_mirror_frustum(&cab, ZCAB_MIRROR_LEFT, 1.0, &left_f) == ZCONTRACT_OK);
    assert(zcab_compute_mirror_frustum(&cab, ZCAB_MIRROR_RIGHT, 1.0, &right_f) == ZCONTRACT_OK);

    /* Wing mirrors look generally rearward (+Z in -Z-forward coords). */
    assert(left_f.forward.z > 0.8);
    assert(right_f.forward.z > 0.8);

    struct zcontract_vec3d in_view = {
        left_f.origin.x + left_f.forward.x * 15.0,
        left_f.origin.y + left_f.forward.y * 15.0,
        left_f.origin.z + left_f.forward.z * 15.0
    };
    struct zcontract_vec3d behind = {
        left_f.origin.x - left_f.forward.x * 5.0,
        left_f.origin.y - left_f.forward.y * 5.0,
        left_f.origin.z - left_f.forward.z * 5.0
    };
    assert(zcab_frustum_contains_point(&left_f, in_view));
    assert(!zcab_frustum_contains_point(&left_f, behind));

    /* NaN plane coefficients must fail closed. */
    zcab_mirror_frustum bad_f = left_f;
    bad_f.planes[0].a = NAN;
    assert(!zcab_frustum_contains_point(&bad_f, in_view));
}

static bool vec3_finite(struct zcontract_vec3d v)
{
    return isfinite(v.x) && isfinite(v.y) && isfinite(v.z);
}

static void assert_frustum_valid(const zcab_mirror_frustum *f)
{
    assert(vec3_finite(f->origin) && vec3_finite(f->forward));
    assert(vec3_finite(f->right) && vec3_finite(f->up));
    for (int p = 0; p < ZCAB_FRUSTUM_PLANES; ++p) {
        assert(isfinite(f->planes[p].a) && isfinite(f->planes[p].b));
        assert(isfinite(f->planes[p].c) && isfinite(f->planes[p].d));
    }
    struct zcontract_vec3d probe = {
        f->origin.x + f->forward.x * 15.0,
        f->origin.y + f->forward.y * 15.0,
        f->origin.z + f->forward.z * 15.0
    };
    assert(zcab_frustum_contains_point(f, probe));
}

static void run_large_dt_case(const zcab_config *cfg)
{
    zcab_state cab;
    zcab_input in = make_cruise_input();
    zcab_pose seat, cam, wheel;
    zcab_mirror_frustum lf, rf;

    assert(zcab_init(&cab, cfg) == ZCONTRACT_OK);
    for (int i = 0; i < 60; ++i) {
        in.road_bump_m = (i % 2 == 0) ? 0.9 : -0.9;
        in.accel_long_mps2 = (i % 3 == 0) ? -12.0 : 8.0;
        in.accel_lat_mps2 = (i % 2 == 0) ? 9.0 : -9.0;
        in.plow_impact = (i == 0 || i == 20) ? 1.0 : 0.0;
        assert(zcab_step(&cab, &in, 0.25) == ZCONTRACT_OK);

        assert(zcab_sample_node_pose(&cab, ZCAB_NODE_DRIVER_SEAT, 1.0, &seat) == ZCONTRACT_OK);
        assert(zcab_sample_node_pose(&cab, ZCAB_NODE_CAMERA_CABIN, 1.0, &cam) == ZCONTRACT_OK);
        assert(zcab_sample_node_pose(&cab, ZCAB_NODE_STEERING_WHEEL, 1.0, &wheel) == ZCONTRACT_OK);
        assert(vec3_finite(seat.pos) && zcontract_si_quat_unit(seat.rot));
        assert(vec3_finite(cam.pos) && zcontract_si_quat_unit(cam.rot));
        assert(vec3_finite(wheel.pos) && zcontract_si_quat_unit(wheel.rot));
        assert(fabs(seat.pos.y - cab.cfg.seat_base_pos.y) <= 0.18 + 1e-9);
        assert(fabs(wheel.pos.y - cab.cfg.wheel_hub_pos.y) <= 0.16 + 1e-9);

        assert(zcab_compute_mirror_frustum(&cab, ZCAB_MIRROR_LEFT, 1.0, &lf) == ZCONTRACT_OK);
        assert(zcab_compute_mirror_frustum(&cab, ZCAB_MIRROR_RIGHT, 1.0, &rf) == ZCONTRACT_OK);
        assert_frustum_valid(&lf);
        assert_frustum_valid(&rf);
    }
}

static void test_large_dt_stability(void)
{
    zcab_config stiff;
    assert(zcab_default_config(&stiff) == ZCONTRACT_OK);
    run_large_dt_case(NULL);

    stiff.cab_heave_hz = 25.0;
    stiff.cab_heave_zeta = 3.0;
    stiff.seat_heave_hz = 25.0;
    stiff.seat_heave_zeta = 3.0;
    run_large_dt_case(&stiff);
}

static uint64_t run_deterministic_scenario(void)
{
    zcab_state cab;
    zcab_input in = make_cruise_input();
    uint64_t d = 0;

    assert(zcab_init(&cab, NULL) == ZCONTRACT_OK);
    assert(zcab_set_switch(&cab, ZCAB_SW_HEADLIGHTS, true) == ZCONTRACT_OK);
    assert(zcab_set_switch(&cab, ZCAB_SW_AMBER_BEACON, true) == ZCONTRACT_OK);
    assert(zcab_set_wiper_mode(&cab, ZCAB_WIPER_LOW) == ZCONTRACT_OK);
    assert(zcab_set_defrost_level(&cab, 0.70) == ZCONTRACT_OK);

    for (int i = 0; i < 90; ++i) {
        in.steer_norm = 0.35 * sin((double)i * 0.08);
        in.road_bump_m = 0.06 * cos((double)i * 0.25);
        in.plow_impact = (i == 30) ? 0.6 : 0.0;
        in.salt_kg = 3500.0 - (double)i * 4.5;
        assert(zcab_step(&cab, &in, 1.0 / 60.0) == ZCONTRACT_OK);
    }
    assert(zcab_digest(&cab, &d) == ZCONTRACT_OK);
    return d;
}

int main(void)
{
    test_fail_closed();
    test_switches_and_gauges();
    test_pose_and_mirrors();
    test_large_dt_stability();

    static const uint64_t k_golden = UINT64_C(0x20d79eb2f53cef95);
    uint64_t d1 = run_deterministic_scenario();
    uint64_t d2 = run_deterministic_scenario();
    assert(d1 == d2);
    assert(d1 == k_golden);
    printf("test_zcabin PASS digest=%016" PRIx64 "\n", d1);
    return 0;
}
