/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#undef NDEBUG
#include "ztruck/ztruck.h"

#include <assert.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

static struct ztrk_input make_base_input(enum zsg_surface surf)
{
    struct ztrk_input in = {0};
    in.gear = 1;
    in.drive_mode = ZTRK_DRIVE_6X4;
    in.diff_mode = ZD_LSD;
    for (uint32_t i = 0; i < ZTRK_MAX_WHEELS; ++i) {
        in.wheels[i].surface = surf;
        in.wheels[i].weather = (struct zsg_weather){
            .wetness = (surf == ZSG_PACKED_SNOW) ? 0.15 : 0.0,
            .snow_cover = (surf == ZSG_PACKED_SNOW) ? 0.75 : 0.0,
            .ambient_c = -4.0
        };
    }
    return in;
}

static void test_presets_and_inertia(void)
{
    struct ztrk_config c3 = ztrk_default_snowplow();
    assert(ztrk_validate_config(&c3) == ZCONTRACT_OK);
    assert(c3.axle_count == 3);
    assert(strcmp(ZTRK_NODE_CHASSIS, "Chassis") == 0);
    assert(strcmp(ZTRK_NODE_CAB, "Cab") == 0);
    assert(strcmp(ZTRK_NODE_SALT_HOPPER, "Salt_Hopper") == 0);
    assert(strcmp(ztrk_wheel_name(3, ZTRK_WHEEL_FL), "Wheel_FL") == 0);
    assert(strcmp(ztrk_wheel_name(3, ZTRK_WHEEL_ML), "Wheel_ML") == 0);
    assert(strcmp(ztrk_wheel_name(3, ZTRK_WHEEL_RR), "Wheel_RR") == 0);

    struct ztrk_inertia i_empty = {0}, i_full = {0};
    assert(ztrk_compute_inertia(&c3, 0.0, &i_empty) == ZCONTRACT_OK);
    assert(ztrk_compute_inertia(&c3, 6800.0, &i_full) == ZCONTRACT_OK);
    assert(fabs(i_empty.total_mass_kg - 11200.0) < 1e-6);
    assert(fabs(i_full.total_mass_kg - 18000.0) < 1e-6);
    assert(i_full.cg_x_m < i_empty.cg_x_m);
    assert(i_full.izz_kg_m2 > i_empty.izz_kg_m2);

    struct ztrk_config c2 = {0}, c4 = {0};
    assert(ztrk_preset_axles(2, &c2) == ZCONTRACT_OK);
    assert(ztrk_preset_axles(4, &c4) == ZCONTRACT_OK);
    assert(ztrk_validate_config(&c2) == ZCONTRACT_OK);
    assert(ztrk_validate_config(&c4) == ZCONTRACT_OK);
    assert(ztrk_preset_axles(5, &c4) == ZCONTRACT_OUT_OF_RANGE);
}

static void test_ackermann_and_load_transfer(void)
{
    struct ztrk_config cfg = ztrk_default_snowplow();
    double l = 0.0, r = 0.0;
    assert(ztrk_ackermann_angles(&cfg, 0.8, &l, &r) == ZCONTRACT_OK);
    assert(l > r && r > 0.0);
    double l2 = 0.0, r2 = 0.0;
    assert(ztrk_ackermann_angles(&cfg, -0.8, &l2, &r2) == ZCONTRACT_OK);
    assert(fabs(l + r2) < 1e-12 && fabs(r + l2) < 1e-12);

    struct ztrk_state st = {0};
    assert(ztrk_init(&cfg, 6800.0, &st) == ZCONTRACT_OK);
    struct ztrk_input in = make_base_input(ZSG_DRY_ASPHALT);
    in.throttle = 0.9;
    in.gear = 1;
    struct ztrk_step_diag diag = {0};
    for (int k = 0; k < 40; ++k)
        assert(ztrk_step(&cfg, &in, 0.02, &st, &diag) == ZCONTRACT_OK);

    double expected_weight = 18000.0 * cfg.gravity_m_s2;
    assert(fabs(diag.total_normal_n - expected_weight) < 1.0);
    assert(st.vx_m_s > 1.5);

    /* Hard braking transfers load onto front axle. */
    double front_before = st.wheels[ZTRK_WHEEL_FL].normal_load_n
                        + st.wheels[ZTRK_WHEEL_FR].normal_load_n;
    in.throttle = 0.0;
    in.service_brake = 1.0;
    for (int k = 0; k < 20; ++k)
        assert(ztrk_step(&cfg, &in, 0.02, &st, &diag) == ZCONTRACT_OK);
    double front_braking = st.wheels[ZTRK_WHEEL_FL].normal_load_n
                         + st.wheels[ZTRK_WHEEL_FR].normal_load_n;
    assert(front_braking > front_before + 1000.0);
    /* Active zs_step substepping produces non-zero chassis pitch during braking. */
    assert(fabs(st.pitch_rad) > 1.0e-4);
}

static void test_banked_road_and_validation(void)
{
    struct ztrk_config cfg = ztrk_default_snowplow();
    struct ztrk_state st = {0};
    assert(ztrk_init(&cfg, 6800.0, &st) == ZCONTRACT_OK);

    /* Right-down bank (bank_rad > 0) on dry asphalt loads downhill right tires at rest. */
    struct ztrk_input in = make_base_input(ZSG_DRY_ASPHALT);
    in.gear = 0;
    in.service_brake = 1.0;
    in.bank_rad = 0.14;
    for (int k = 0; k < 5; ++k)
        assert(ztrk_step(&cfg, &in, 0.02, &st, NULL) == ZCONTRACT_OK);
    for (uint32_t a = 0; a < cfg.axle_count; ++a) {
        double fl = st.wheels[a * 2].normal_load_n;
        double fr = st.wheels[a * 2 + 1].normal_load_n;
        assert(fr > fl + 2000.0);
    }

    /* Without braking on a steep icy right-down bank, gravity pulls truck downhill (-Y). */
    assert(ztrk_init(&cfg, 6800.0, &st) == ZCONTRACT_OK);
    in = make_base_input(ZSG_ICE);
    in.gear = 0;
    in.bank_rad = 0.35;
    for (int k = 0; k < 50; ++k)
        assert(ztrk_step(&cfg, &in, 0.02, &st, NULL) == ZCONTRACT_OK);
    assert(st.vy_m_s < -0.5 && st.y_m < -0.2);

    /* Config, input, and uninitialized-state validation checks. */
    struct ztrk_config bad_cfg = cfg;
    bad_cfg.drivetrain.count = 0;
    assert(ztrk_validate_config(&bad_cfg) == ZCONTRACT_OUT_OF_RANGE);
    bad_cfg = cfg;
    bad_cfg.drivetrain.peak = bad_cfg.drivetrain.idle;
    assert(ztrk_validate_config(&bad_cfg) == ZCONTRACT_OUT_OF_RANGE);
    bad_cfg = cfg;
    bad_cfg.tire_compound = ZSG_COMPOUND_COUNT;
    assert(ztrk_validate_config(&bad_cfg) == ZCONTRACT_OUT_OF_RANGE);
    bad_cfg = cfg;
    bad_cfg.drag_area_m2 = -1.0;
    assert(ztrk_validate_config(&bad_cfg) == ZCONTRACT_OUT_OF_RANGE);

    struct ztrk_input bad_in = make_base_input(ZSG_DRY_ASPHALT);
    bad_in.wheels[0].surface = ZSG_SURFACE_COUNT;
    assert(ztrk_step(&cfg, &bad_in, 0.02, &st, NULL) == ZCONTRACT_OUT_OF_RANGE);
    bad_in = make_base_input(ZSG_DRY_ASPHALT);
    bad_in.wheels[1].weather.wetness = NAN;
    assert(ztrk_step(&cfg, &bad_in, 0.02, &st, NULL) == ZCONTRACT_OUT_OF_RANGE);

    struct ztrk_state zero_st = {0};
    struct ztrk_input ok_in = make_base_input(ZSG_DRY_ASPHALT);
    assert(ztrk_step(&cfg, &ok_in, 0.02, &zero_st, NULL) == ZCONTRACT_OUT_OF_RANGE);
}

static void test_hill_climb_reverse_and_brakes(void)
{
    struct ztrk_config cfg = ztrk_default_snowplow();
    struct ztrk_state st = {0};
    assert(ztrk_init(&cfg, 5000.0, &st) == ZCONTRACT_OK);

    /* Climb an 8% uphill grade in 6x6 locked mode on packed snow. */
    struct ztrk_input in = make_base_input(ZSG_PACKED_SNOW);
    in.throttle = 0.95;
    in.gear = 1;
    in.drive_mode = ZTRK_DRIVE_6X6;
    in.diff_mode = ZD_LOCKED;
    in.grade_rad = atan(0.08);
    for (int k = 0; k < 150; ++k)
        assert(ztrk_step(&cfg, &in, 0.02, &st, NULL) == ZCONTRACT_OK);
    assert(st.vx_m_s > 2.0);
    assert(st.z_m > 0.3);

    /* Engine brake slows the truck on flat ground without service brake. */
    in.grade_rad = 0.0;
    in.throttle = 0.0;
    in.engine_brake = 1.0;
    double v_before_eb = st.vx_m_s;
    for (int k = 0; k < 60; ++k)
        assert(ztrk_step(&cfg, &in, 0.02, &st, NULL) == ZCONTRACT_OK);
    assert(st.vx_m_s < v_before_eb - 0.5);

    /* Reverse gear moves backward cleanly from rest. */
    assert(ztrk_init(&cfg, 5000.0, &st) == ZCONTRACT_OK);
    in = make_base_input(ZSG_DRY_ASPHALT);
    in.gear = -1;
    in.throttle = 0.7;
    for (int k = 0; k < 60; ++k)
        assert(ztrk_step(&cfg, &in, 0.02, &st, NULL) == ZCONTRACT_OK);
    assert(st.vx_m_s < -1.0 && st.x_m < -0.5);
}

static void test_plow_coupling_and_determinism(void)
{
    struct ztrk_config cfg = ztrk_default_snowplow();
    struct ztrk_state s_free = {0}, s_plow = {0}, s_replay = {0};
    assert(ztrk_init(&cfg, 6800.0, &s_free) == ZCONTRACT_OK);
    assert(ztrk_init(&cfg, 6800.0, &s_plow) == ZCONTRACT_OK);
    assert(ztrk_init(&cfg, 6800.0, &s_replay) == ZCONTRACT_OK);

    struct ztrk_input in_free = make_base_input(ZSG_PACKED_SNOW);
    in_free.gear = 2;
    in_free.throttle = 0.85;
    in_free.drive_mode = ZTRK_DRIVE_6X6;

    struct ztrk_input in_plow = in_free;
    in_plow.plow.fx_n = -14000.0;
    in_plow.plow.fy_n = 4500.0;
    in_plow.plow.fz_n = 3200.0;
    in_plow.plow.yaw_nm = 6000.0;

    for (int k = 0; k < 100; ++k) {
        assert(ztrk_step(&cfg, &in_free, 0.02, &s_free, NULL) == ZCONTRACT_OK);
        assert(ztrk_step(&cfg, &in_plow, 0.02, &s_plow, NULL) == ZCONTRACT_OK);
        assert(ztrk_step(&cfg, &in_plow, 0.02, &s_replay, NULL) == ZCONTRACT_OK);
    }

    assert(s_plow.vx_m_s < s_free.vx_m_s - 0.5);
    assert(fabs(s_plow.heading_rad - s_free.heading_rad) > 0.005);
    assert(fabs(s_plow.yaw_rate_rad_s) > fabs(s_free.yaw_rate_rad_s) + 0.002);
    assert(ztrk_digest(&s_plow) == ztrk_digest(&s_replay));
    assert(ztrk_digest(&s_plow) != 0);

    /* Invalid call leaves state intact. */
    uint64_t before = ztrk_digest(&s_plow);
    struct ztrk_input bad = in_plow;
    bad.throttle = 2.5;
    assert(ztrk_step(&cfg, &bad, 0.02, &s_plow, NULL) == ZCONTRACT_OUT_OF_RANGE);
    assert(ztrk_digest(&s_plow) == before);
}

static void test_4axle_heavy_carrier(void)
{
    struct ztrk_config c4 = {0};
    assert(ztrk_preset_axles(4, &c4) == ZCONTRACT_OK);
    struct ztrk_state st = {0};
    assert(ztrk_init(&c4, 9000.0, &st) == ZCONTRACT_OK);
    struct ztrk_input in = make_base_input(ZSG_DRY_ASPHALT);
    in.throttle = 0.8;
    in.steer = 0.25;
    struct ztrk_step_diag diag = {0};
    for (int k = 0; k < 80; ++k)
        assert(ztrk_step(&c4, &in, 0.02, &st, &diag) == ZCONTRACT_OK);
    assert(st.vx_m_s > 2.0);
    assert(st.heading_rad > 0.01);
    assert(fabs(st.roll_rad) > 1.0e-4);
    assert(fabs(diag.total_normal_n - 22800.0 * c4.gravity_m_s2) < 1.0);
}

int main(void)
{
    test_presets_and_inertia();
    test_ackermann_and_load_transfer();
    test_banked_road_and_validation();
    test_hill_climb_reverse_and_brakes();
    test_plow_coupling_and_determinism();
    test_4axle_heavy_carrier();
    printf("ztruck tests PASS\n");
    return 0;
}
