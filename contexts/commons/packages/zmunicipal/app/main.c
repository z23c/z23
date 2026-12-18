/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zmunicipal/zmunicipal.h"

#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

static int run_ops_demo(zmun_route_plan *plan, zmun_progress *prog, uint64_t *ops_d)
{
    static uint8_t snap[8192];
    zmun_ops ops, restored;
    uint32_t s0 = 0, s1 = 0, m0 = 0;
    size_t written = 0;

    if (zmun_ops_init(&ops, NULL) != ZCONTRACT_OK) return 0;
    zmun_segment hosp = {
        .priority = ZMUN_PRI_HOSPITAL, .x0 = 0.0, .z0 = 0.0, .x1 = 0.0, .z1 = 450.0,
        .length_m = 450.0, .width_m = 7.5, .snow_depth_m = 0.24, .target_clear_frac = 0.85
    };
    zmun_segment art = {
        .priority = ZMUN_PRI_ARTERIAL, .x0 = 0.0, .z0 = 450.0, .x1 = 600.0, .z1 = 450.0,
        .length_m = 600.0, .width_m = 8.5, .snow_depth_m = 0.20, .target_clear_frac = 0.85
    };
    if (zmun_add_segment(&ops, &hosp, &s0) != ZCONTRACT_OK) return 0;
    if (zmun_add_segment(&ops, &art, &s1) != ZCONTRACT_OK) return 0;

    zmun_mission mis = {
        .kind = ZMUN_MISSION_HOSPITAL_CORRIDOR,
        .segment_mask = (1u << s0) | (1u << s1),
        .target_clear_pct = 85.0, .time_limit_s = 900.0, .payout_credits = 1500.0,
        .state = ZMUN_MSTATE_PENDING
    };
    if (zmun_add_mission(&ops, &mis, &m0) != ZCONTRACT_OK) return 0;
    if (zmun_accept_mission(&ops, m0) != ZCONTRACT_OK) return 0;
    if (zmun_plan_route(&ops, 0.0, 0.0, 0u, plan) != ZCONTRACT_OK) return 0;

    for (int pass = 0; pass < 3; ++pass) {
        if (zmun_record_pass(&ops, s0, 1.0, true, pass == 0) != ZCONTRACT_OK) return 0;
        if (zmun_record_pass(&ops, s1, 1.0, true, pass == 0) != ZCONTRACT_OK) return 0;
        if (zmun_tick_ops(&ops, 15.0, 0.0001) != ZCONTRACT_OK) return 0;
    }
    if (zmun_save_snapshot(&ops, snap, sizeof snap, &written) != ZCONTRACT_OK) return 0;
    if (zmun_load_snapshot(&restored, snap, written) != ZCONTRACT_OK) return 0;
    if (zmun_get_progress(&restored, prog) != ZCONTRACT_OK) return 0;
    return zmun_ops_digest(&restored, ops_d) == ZCONTRACT_OK;
}

static int run_audio_demo(zmun_audio_meters *am)
{
    static zmun_audio audio;
    static float pcm[512 * 2];
    zmun_audio_input ain;

    if (zmun_audio_init(&audio, 48000.0) != ZCONTRACT_OK) return 0;
    memset(&ain, 0, sizeof ain);
    ain.diesel_rpm = 1720.0;
    ain.throttle = 0.70;
    ain.engine_load = 0.78;
    ain.turbo_boost = 0.62;
    ain.gear = 3;
    ain.gear_ratio = 2.6;
    ain.speed_mps = 11.0;
    ain.hydraulic_demand = 0.65;
    ain.blade_contact = 1.0;
    ain.blade_downforce = 0.80;
    ain.blade_type = ZMUN_BLADE_STRAIGHT;
    ain.blade_on_asphalt = true;
    ain.slush_depth = 0.55;
    ain.storm_wind_mps = 16.0;
    ain.wind_gust = 0.60;
    ain.cab_window_open = 0.12;
    ain.listen_place = ZVA_CABIN_INTERIOR;
    return zmun_audio_render(&audio, &ain, pcm, 512u, am) == ZCONTRACT_OK;
}

static void digest_u64_le(struct zcontract_digest *d, uint64_t v)
{
    uint8_t b[8];
    for (int i = 0; i < 8; ++i) b[i] = (uint8_t)((v >> (i * 8)) & 0xffu);
    (void)zcontract_digest_update(d, b, sizeof b);
}

int main(void)
{
    static const uint64_t k_golden = UINT64_C(0xee63e3a4ed95a7a3);
    zmun_route_plan plan;
    zmun_progress prog;
    zmun_audio_meters am;
    uint64_t ops_d = 0;
    struct zcontract_digest final_d;

    if (!run_ops_demo(&plan, &prog, &ops_d)) return 1;
    if (!run_audio_demo(&am)) return 1;

    zcontract_digest_init(&final_d);
    digest_u64_le(&final_d, ops_d);
    digest_u64_le(&final_d, am.digest);
    uint64_t digest = zcontract_digest_finish(&final_d);

    printf("clear_pct=%.1f credits=%.0f route_n=%u scrape_rms=%.4f wind_rms=%.4f digest=%016" PRIx64 "\n",
           prog.overall_clear_pct, prog.budget_credits, plan.count,
           am.scrape_rms, am.storm_wind_rms, digest);
    return (digest == k_golden) ? 0 : 2;
}
