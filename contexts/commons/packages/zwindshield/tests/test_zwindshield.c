/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#undef NDEBUG
#include "zwindshield/zwindshield.h"

#include <assert.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

enum { TEST_W = 32, TEST_H = 16, TEST_N = TEST_W * TEST_H };

static zwnd_input make_storm_input(void)
{
    zwnd_input in;
    memset(&in, 0, sizeof in);
    in.snowfall_rate = 0.85;
    in.ambient_temp_c = -12.0;
    in.humidity = 0.88;
    in.vehicle_speed_mps = 12.0;
    in.crosswind_mps = 6.5;
    in.defrost_level = 0.0;
    in.cabin_temp_c = 18.0;
    in.wiper_mode = ZWND_WIPER_OFF;
    in.mist_trigger = false;
    return in;
}

static void test_fail_closed(void)
{
    static zwnd_cell grid[TEST_N];
    static uint8_t rgba[TEST_N * 4];
    zwnd_state ws;
    zwnd_metrics m;
    zwnd_wiper_pose wp;
    zwnd_input in = make_storm_input();
    uint64_t d = 0;

    memset(&ws, 0, sizeof ws);
    assert(zwnd_default_config(NULL) == ZCONTRACT_INVALID_ARG);
    assert(zwnd_init(NULL, grid, TEST_W, TEST_H, TEST_N, NULL) == ZCONTRACT_INVALID_ARG);
    assert(zwnd_init(&ws, grid, 2, TEST_H, TEST_N, NULL) == ZCONTRACT_OUT_OF_RANGE);
    assert(zwnd_init(&ws, grid, TEST_W, TEST_H, TEST_N - 1, NULL) == ZCONTRACT_CAPACITY);
    assert(zwnd_step(&ws, &in, 0.05) == ZCONTRACT_STALE_HANDLE);
    assert(zwnd_get_metrics(&ws, &m) == ZCONTRACT_STALE_HANDLE);
    assert(zwnd_digest(&ws, &d) == ZCONTRACT_STALE_HANDLE);

    assert(zwnd_init(&ws, grid, TEST_W, TEST_H, TEST_N, NULL) == ZCONTRACT_OK);
    assert(zwnd_reset_glass(&ws, 1.5f, 0.0f, 0.0f, -5.0f) == ZCONTRACT_OUT_OF_RANGE);
    assert(zwnd_reset_glass(&ws, NAN, 0.0f, 0.0f, -5.0f) == ZCONTRACT_INVALID_ARG);
    assert(zwnd_get_wiper_pose(&ws, (zwnd_wiper_id)2, &wp) == ZCONTRACT_OUT_OF_RANGE);
    assert(zwnd_export_rgba(&ws, rgba, TEST_N * 4 - 1) == ZCONTRACT_CAPACITY);

    zwnd_state snap = ws;
    in.snowfall_rate = 1.2;
    assert(zwnd_step(&ws, &in, 0.05) == ZCONTRACT_OUT_OF_RANGE);
    assert(memcmp(&ws, &snap, sizeof ws) == 0);
    assert(zwnd_step(&ws, &in, 0.0) == ZCONTRACT_OUT_OF_RANGE);

    /* Validate wiper angle bounds and park angle containment. */
    zwnd_config bad_cfg;
    assert(zwnd_default_config(&bad_cfg) == ZCONTRACT_OK);
    bad_cfg.wipers[ZWND_WIPER_L].sweep_min_rad = -4.0;
    assert(zwnd_init(&ws, grid, TEST_W, TEST_H, TEST_N, &bad_cfg) == ZCONTRACT_OUT_OF_RANGE);

    assert(zwnd_default_config(&bad_cfg) == ZCONTRACT_OK);
    bad_cfg.wipers[ZWND_WIPER_R].sweep_max_rad = 4.0;
    assert(zwnd_init(&ws, grid, TEST_W, TEST_H, TEST_N, &bad_cfg) == ZCONTRACT_OUT_OF_RANGE);

    assert(zwnd_default_config(&bad_cfg) == ZCONTRACT_OK);
    bad_cfg.wipers[ZWND_WIPER_L].park_angle_rad = 1.0;
    assert(zwnd_init(&ws, grid, TEST_W, TEST_H, TEST_N, &bad_cfg) == ZCONTRACT_OUT_OF_RANGE);
}

static void test_snow_wiper_defrost_cycle(void)
{
    static zwnd_cell grid[TEST_N];
    static uint8_t rgba[TEST_N * 4];
    zwnd_state ws;
    zwnd_input in = make_storm_input();
    zwnd_metrics m_start, m_buildup, m_wiped, m_defrost;
    zwnd_wiper_pose wl, wr;

    assert(strcmp(zwnd_wiper_name(ZWND_WIPER_L), "Wiper_L") == 0);
    assert(strcmp(zwnd_wiper_name(ZWND_WIPER_R), "Wiper_R") == 0);
    assert(zwnd_init(&ws, grid, TEST_W, TEST_H, TEST_N, NULL) == ZCONTRACT_OK);
    assert(zwnd_reset_glass(&ws, 0.0f, 0.0f, 0.0f, -10.0f) == ZCONTRACT_OK);
    assert(zwnd_get_metrics(&ws, &m_start) == ZCONTRACT_OK);
    assert(m_start.driver_visibility > 0.99);

    /* Phase 1: Blizzard snow + frost buildup with wipers off and no defrost. */
    for (int i = 0; i < 160; ++i)
        assert(zwnd_step(&ws, &in, 0.05) == ZCONTRACT_OK);
    assert(zwnd_get_metrics(&ws, &m_buildup) == ZCONTRACT_OK);
    assert(m_buildup.mean_snow > 0.35);
    assert(m_buildup.mean_frost > 0.04);
    assert(m_buildup.driver_visibility < 0.55);

    /* Phase 2: Turn wipers to HIGH -> clears snow along swept arc rapidly. */
    in.wiper_mode = ZWND_WIPER_HIGH;
    double min_angle = 10.0;
    for (int i = 0; i < 60; ++i) {
        assert(zwnd_step(&ws, &in, 0.05) == ZCONTRACT_OK);
        assert(zwnd_get_wiper_pose(&ws, ZWND_WIPER_L, &wl) == ZCONTRACT_OK);
        assert(zwnd_get_wiper_pose(&ws, ZWND_WIPER_R, &wr) == ZCONTRACT_OK);
        if (wl.angle_rad < min_angle) min_angle = wl.angle_rad;
    }
    assert(min_angle < 1.35);
    assert(zwnd_get_metrics(&ws, &m_wiped) == ZCONTRACT_OK);
    assert(m_wiped.driver_visibility > m_buildup.driver_visibility + 0.25);

    /* Phase 3: Heavy frosted glass + full bottom-vent defrost melts frost upward. */
    assert(zwnd_reset_glass(&ws, 0.15f, 0.75f, 0.05f, -12.0f) == ZCONTRACT_OK);
    zwnd_metrics m_frozen;
    assert(zwnd_get_metrics(&ws, &m_frozen) == ZCONTRACT_OK);
    in.snowfall_rate = 0.20;
    in.defrost_level = 1.0;
    in.wiper_mode = ZWND_WIPER_LOW;
    for (int i = 0; i < 400; ++i)
        assert(zwnd_step(&ws, &in, 0.05) == ZCONTRACT_OK);
    assert(zwnd_get_metrics(&ws, &m_defrost) == ZCONTRACT_OK);
    assert(m_defrost.mean_temp_c > m_frozen.mean_temp_c + 10.0);
    assert(m_defrost.mean_frost < m_frozen.mean_frost * 0.6);
    assert(m_defrost.driver_visibility > m_frozen.driver_visibility + 0.35);

    /* Bottom row near defrost ducts must be warmer than top row. */
    float bot_t = grid[0 * TEST_W + 9].temp_c;
    float top_t = grid[(TEST_H - 1) * TEST_W + 9].temp_c;
    assert(bot_t > top_t + 3.0f);

    /* Export RGBA mask and verify opacity channel tracks occlusion. */
    assert(zwnd_export_rgba(&ws, rgba, sizeof rgba) == ZCONTRACT_OK);
    size_t alpha_sum = 0;
    for (size_t i = 0; i < TEST_N; ++i) alpha_sum += rgba[i * 4 + 3];
    assert(alpha_sum > 0 && alpha_sum < TEST_N * 255u);
}

static void test_wiper_sync_and_park(void)
{
    static zwnd_cell grid[TEST_N];
    zwnd_state ws;
    zwnd_config cfg;
    zwnd_input in = make_storm_input();
    zwnd_wiper_pose wl, wr;

    assert(zwnd_default_config(&cfg) == ZCONTRACT_OK);
    assert(zwnd_init(&ws, grid, TEST_W, TEST_H, TEST_N, &cfg) == ZCONTRACT_OK);
    double park_l = cfg.wipers[ZWND_WIPER_L].park_angle_rad;
    double park_r = cfg.wipers[ZWND_WIPER_R].park_angle_rad;

    /* Mist trigger: one complete synchronized sweep then clean park for both. */
    in.wiper_mode = ZWND_WIPER_OFF;
    in.mist_trigger = true;
    assert(zwnd_step(&ws, &in, 0.05) == ZCONTRACT_OK);
    in.mist_trigger = false;
    assert(zwnd_get_wiper_pose(&ws, ZWND_WIPER_L, &wl) == ZCONTRACT_OK);
    assert(zwnd_get_wiper_pose(&ws, ZWND_WIPER_R, &wr) == ZCONTRACT_OK);
    assert(!wl.parked && !wr.parked);

    bool parked_mist = false;
    for (int i = 0; i < 80; ++i) {
        assert(zwnd_step(&ws, &in, 0.05) == ZCONTRACT_OK);
        assert(zwnd_get_wiper_pose(&ws, ZWND_WIPER_L, &wl) == ZCONTRACT_OK);
        assert(zwnd_get_wiper_pose(&ws, ZWND_WIPER_R, &wr) == ZCONTRACT_OK);
        assert(wl.parked == wr.parked);
        if (wl.parked) {
            assert(wl.angle_rad == park_l);
            assert(wr.angle_rad == park_r);
            parked_mist = true;
            break;
        }
    }
    assert(parked_mist);

    /* Intermittent mode: multiple wait/sweep/park cycles stay synchronized. */
    in.wiper_mode = ZWND_WIPER_INTERMITTENT;
    int sweeps_completed = 0;
    bool prev_parked = true;
    for (int i = 0; i < 220; ++i) {
        assert(zwnd_step(&ws, &in, 0.05) == ZCONTRACT_OK);
        assert(zwnd_get_wiper_pose(&ws, ZWND_WIPER_L, &wl) == ZCONTRACT_OK);
        assert(zwnd_get_wiper_pose(&ws, ZWND_WIPER_R, &wr) == ZCONTRACT_OK);
        assert(wl.parked == wr.parked);
        if (wl.parked) {
            assert(wl.angle_rad == park_l);
            assert(wr.angle_rad == park_r);
            if (!prev_parked) sweeps_completed++;
        }
        prev_parked = wl.parked;
    }
    assert(sweeps_completed >= 2);
}

static void test_defrost_large_dt_stability(void)
{
    static zwnd_cell grid[TEST_N];
    zwnd_state ws;
    zwnd_input in = make_storm_input();
    zwnd_metrics m;

    assert(zwnd_init(&ws, grid, TEST_W, TEST_H, TEST_N, NULL) == ZCONTRACT_OK);
    assert(zwnd_reset_glass(&ws, 0.1f, 0.7f, 0.0f, -12.0f) == ZCONTRACT_OK);
    in.defrost_level = 1.0;
    in.cabin_temp_c = 22.0;
    in.ambient_temp_c = -12.0;
    in.wiper_mode = ZWND_WIPER_OFF;

    double prev_mean = -12.0;
    float prev_duct = -12.0f;
    for (int step = 0; step < 80; ++step) {
        assert(zwnd_step(&ws, &in, 0.25) == ZCONTRACT_OK);
        assert(zwnd_get_metrics(&ws, &m) == ZCONTRACT_OK);
        assert(isfinite(m.mean_temp_c));
        assert(m.mean_temp_c >= prev_mean - 1e-3);
        float duct_t = grid[0 * TEST_W + 9].temp_c;
        assert(duct_t >= prev_duct - 1e-3f);
        for (size_t i = 0; i < TEST_N; ++i) {
            assert(isfinite(grid[i].temp_c));
            assert(grid[i].temp_c >= -12.5f && grid[i].temp_c <= 48.5f);
        }
        prev_mean = m.mean_temp_c;
        prev_duct = duct_t;
    }
    assert(grid[0 * TEST_W + 9].temp_c > grid[(TEST_H - 1) * TEST_W + 9].temp_c + 2.0f);
}

static uint64_t run_golden_sim(void)
{
    static zwnd_cell grid[TEST_N];
    zwnd_state ws;
    zwnd_input in = make_storm_input();
    uint64_t d = 0;

    assert(zwnd_init(&ws, grid, TEST_W, TEST_H, TEST_N, NULL) == ZCONTRACT_OK);
    assert(zwnd_reset_glass(&ws, 0.1f, 0.3f, 0.0f, -8.0f) == ZCONTRACT_OK);
    for (int i = 0; i < 120; ++i) {
        if (i == 40) {
            in.wiper_mode = ZWND_WIPER_LOW;
            in.defrost_level = 0.9;
        }
        assert(zwnd_step(&ws, &in, 0.05) == ZCONTRACT_OK);
    }
    assert(zwnd_digest(&ws, &d) == ZCONTRACT_OK);
    return d;
}

int main(void)
{
    test_fail_closed();
    test_snow_wiper_defrost_cycle();
    test_wiper_sync_and_park();
    test_defrost_large_dt_stability();

    static const uint64_t k_golden = UINT64_C(0x0dce5f040edf3c25);
    uint64_t d1 = run_golden_sim();
    uint64_t d2 = run_golden_sim();
    assert(d1 == d2);
    assert(d1 == k_golden);
    printf("test_zwindshield PASS digest=%016" PRIx64 "\n", d1);
    return 0;
}
