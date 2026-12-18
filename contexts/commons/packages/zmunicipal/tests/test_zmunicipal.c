/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#undef NDEBUG
#include "zmunicipal/zmunicipal.h"

#include <assert.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

static zmun_segment make_seg(zmun_priority pri, double x0, double z0,
                             double x1, double z1, double width_m, double depth_m)
{
    zmun_segment s;
    double dx = x1 - x0, dz = z1 - z0;
    memset(&s, 0, sizeof s);
    s.priority = pri;
    s.x0 = x0;
    s.z0 = z0;
    s.x1 = x1;
    s.z1 = z1;
    s.length_m = sqrt(dx * dx + dz * dz);
    s.width_m = width_m;
    s.snow_depth_m = depth_m;
    s.target_clear_frac = 0.85;
    return s;
}

static zmun_audio_input make_audio_input(void)
{
    zmun_audio_input in;
    memset(&in, 0, sizeof in);
    in.diesel_rpm = 1650.0;
    in.throttle = 0.65;
    in.engine_load = 0.72;
    in.turbo_boost = 0.68;
    in.gear = 3;
    in.gear_ratio = 2.4;
    in.speed_mps = 11.5;
    in.wheel_slip[0] = 0.08;
    in.wheel_slip[1] = 0.08;
    in.wheel_slip[2] = 0.14;
    in.wheel_slip[3] = 0.14;
    in.hydraulic_demand = 0.75;
    in.blade_contact = 1.0;
    in.blade_downforce = 0.85;
    in.blade_type = ZMUN_BLADE_WING;
    in.blade_on_asphalt = true;
    in.backup_alarm_force = false;
    in.slush_depth = 0.60;
    in.storm_wind_mps = 18.0;
    in.wind_gust = 0.70;
    in.cab_window_open = 0.10;
    in.listen_place = ZVA_CABIN_INTERIOR;
    return in;
}

static void digest_u64_le(struct zcontract_digest *d, uint64_t v)
{
    uint8_t b[8];
    for (int i = 0; i < 8; ++i) b[i] = (uint8_t)((v >> (i * 8)) & 0xffu);
    (void)zcontract_digest_update(d, b, sizeof b);
}

static void put_u32_le(uint8_t *dst, uint32_t v)
{
    for (size_t i = 0; i < 4u; ++i)
        dst[i] = (uint8_t)((v >> (i * 8u)) & 0xffu);
}

static void put_u64_le(uint8_t *dst, uint64_t v)
{
    for (size_t i = 0; i < 8u; ++i)
        dst[i] = (uint8_t)((v >> (i * 8u)) & 0xffu);
}

static void recompute_snap_checksum(uint8_t *buf, size_t len)
{
    struct zcontract_digest d;
    zcontract_digest_init(&d);
    (void)zcontract_digest_update(&d, buf, 12u);
    if (len > 20u)
        (void)zcontract_digest_update(&d, buf + 20u, len - 20u);
    put_u64_le(buf + 12u, zcontract_digest_finish(&d));
}

static void test_snapshot_negative_cases(const uint8_t *valid_snap, size_t len)
{
    static uint8_t bad[8192];
    zmun_ops restored, keep;

    assert(zmun_ops_init(&restored, NULL) == ZCONTRACT_OK);
    keep = restored;

    /* NaN counter (total_plowed_m at body offset 24 => buf offset 44). */
    memcpy(bad, valid_snap, len);
    put_u64_le(bad + 44u, UINT64_C(0x7ff8000000000000));
    recompute_snap_checksum(bad, len);
    assert(zmun_load_snapshot(&restored, bad, len) == ZCONTRACT_CORRUPT);
    assert(memcmp(&restored, &keep, sizeof restored) == 0);

    /* Mismatched segment ID (seg[0].id at buf offset 100). */
    memcpy(bad, valid_snap, len);
    put_u32_le(bad + 100u, 99u);
    recompute_snap_checksum(bad, len);
    assert(zmun_load_snapshot(&restored, bad, len) == ZCONTRACT_CORRUPT);
    assert(memcmp(&restored, &keep, sizeof restored) == 0);

    /* Unknown flag bits (flags at buf offset 72). */
    memcpy(bad, valid_snap, len);
    bad[72u] |= 0x04u;
    recompute_snap_checksum(bad, len);
    assert(zmun_load_snapshot(&restored, bad, len) == ZCONTRACT_CORRUPT);
    assert(memcmp(&restored, &keep, sizeof restored) == 0);

    /* Non-zero reserved u32 in segment (seg[0].reserved at buf offset 112). */
    memcpy(bad, valid_snap, len);
    put_u32_le(bad + 112u, 1u);
    recompute_snap_checksum(bad, len);
    assert(zmun_load_snapshot(&restored, bad, len) == ZCONTRACT_CORRUPT);
    assert(memcmp(&restored, &keep, sizeof restored) == 0);

    /* Corrupted in-memory segment_count rejected by save. */
    size_t written = 0;
    zmun_ops corrupt_ops = restored;
    corrupt_ops.segment_count = ZMUN_MAX_SEGMENTS + 1u;
    assert(zmun_save_snapshot(&corrupt_ops, bad, sizeof bad, &written) ==
           ZCONTRACT_CORRUPT);
}

static void test_ops_fail_closed(void)
{
    static uint8_t snap_buf[8192];
    zmun_ops ops;
    zmun_progress prog;
    zmun_route_plan plan;
    size_t written = 0;
    uint64_t dig = 0;

    memset(&ops, 0, sizeof ops);
    assert(zmun_ops_init(NULL, NULL) == ZCONTRACT_INVALID_ARG);
    assert(zmun_get_progress(&ops, &prog) == ZCONTRACT_STALE_HANDLE);
    assert(zmun_plan_route(&ops, 0.0, 0.0, 0u, &plan) == ZCONTRACT_STALE_HANDLE);
    assert(zmun_ops_digest(&ops, &dig) == ZCONTRACT_STALE_HANDLE);
    assert(zmun_save_snapshot(&ops, snap_buf, sizeof snap_buf, &written) ==
           ZCONTRACT_STALE_HANDLE);

    zmun_loadout bad_l = {ZMUN_BLADE_STRAIGHT, 500.0, 4000.0, 4000.0, true, true};
    assert(zmun_ops_init(&ops, &bad_l) == ZCONTRACT_OUT_OF_RANGE);
    assert(zmun_ops_init(&ops, NULL) == ZCONTRACT_OK);
    assert(zmun_refill_hopper(&ops, -10.0) == ZCONTRACT_OUT_OF_RANGE);
    assert(zmun_record_pass(&ops, 0u, 0.5, true, true) == ZCONTRACT_NOT_FOUND);
    assert(zmun_accept_mission(&ops, 0u) == ZCONTRACT_NOT_FOUND);
    assert(zmun_tick_ops(&ops, 0.0, 0.0) == ZCONTRACT_OUT_OF_RANGE);
    assert(zmun_load_snapshot(&ops, snap_buf, 16u) == ZCONTRACT_CORRUPT);
}

static void test_route_missions_and_snapshot(void)
{
    static uint8_t snap_buf[8192];
    zmun_ops ops, restored;
    zmun_route_plan plan;
    zmun_progress prog;
    uint32_t s0 = 0, s1 = 0, s2 = 0, m0 = 0;
    size_t written = 0;
    uint64_t d_before = 0, d_after = 0;

    assert(zmun_ops_init(&ops, NULL) == ZCONTRACT_OK);
    zmun_loadout wing = {ZMUN_BLADE_WING, 160.0, 4500.0, 4500.0, true, true};
    assert(zmun_set_loadout(&ops, &wing) == ZCONTRACT_OK);

    zmun_segment seg_res = make_seg(ZMUN_PRI_RESIDENTIAL, 0.0, 0.0, 0.0, 300.0, 6.0, 0.18);
    zmun_segment seg_hosp = make_seg(ZMUN_PRI_HOSPITAL, 100.0, 0.0, 100.0, 500.0, 8.0, 0.22);
    zmun_segment seg_art = make_seg(ZMUN_PRI_ARTERIAL, 100.0, 500.0, 700.0, 500.0, 9.0, 0.20);
    assert(zmun_add_segment(&ops, &seg_res, &s0) == ZCONTRACT_OK);
    assert(zmun_add_segment(&ops, &seg_hosp, &s1) == ZCONTRACT_OK);
    assert(zmun_add_segment(&ops, &seg_art, &s2) == ZCONTRACT_OK);

    zmun_mission mis = {
        .id = 0,
        .kind = ZMUN_MISSION_HOSPITAL_CORRIDOR,
        .segment_mask = (1u << s1) | (1u << s2),
        .target_clear_pct = 85.0,
        .time_limit_s = 600.0,
        .elapsed_s = 0.0,
        .payout_credits = 1200.0,
        .state = ZMUN_MSTATE_PENDING
    };
    assert(zmun_add_mission(&ops, &mis, &m0) == ZCONTRACT_OK);
    assert(zmun_accept_mission(&ops, m0) == ZCONTRACT_OK);

    /* Route planner must prioritize hospital -> arterial -> residential. */
    assert(zmun_plan_route(&ops, 0.0, 0.0, 0u, &plan) == ZCONTRACT_OK);
    assert(plan.count == 3u);
    assert(plan.segment_ids[0] == s1);
    assert(plan.segment_ids[1] == s2);
    assert(plan.segment_ids[2] == s0);
    assert(plan.total_distance_m > 1400.0);
    assert(plan.est_salt_kg > 100.0);

    /* Record clearing passes on hospital & arterial segments. */
    assert(zmun_record_pass(&ops, s1, 1.0, true, true) == ZCONTRACT_OK);
    assert(zmun_record_pass(&ops, s1, 1.0, true, false) == ZCONTRACT_OK);
    assert(zmun_record_pass(&ops, s2, 1.0, true, true) == ZCONTRACT_OK);
    assert(zmun_record_pass(&ops, s2, 1.0, true, false) == ZCONTRACT_OK);
    assert(zmun_tick_ops(&ops, 10.0, 0.0002) == ZCONTRACT_OK);

    assert(zmun_get_progress(&ops, &prog) == ZCONTRACT_OK);
    assert(prog.priority_clear_pct >= 85.0);
    assert(prog.missions_complete == 1u);
    assert(prog.budget_credits == 1200.0);
    assert(prog.total_salt_kg > 150.0);

    /* Binary snapshot save + bit-exact restore + tamper rejection. */
    assert(zmun_snapshot_size() <= sizeof snap_buf);
    assert(zmun_save_snapshot(&ops, snap_buf, sizeof snap_buf, &written) == ZCONTRACT_OK);
    assert(zmun_ops_digest(&ops, &d_before) == ZCONTRACT_OK);

    assert(zmun_ops_init(&restored, NULL) == ZCONTRACT_OK);
    assert(zmun_load_snapshot(&restored, snap_buf, written) == ZCONTRACT_OK);
    assert(zmun_ops_digest(&restored, &d_after) == ZCONTRACT_OK);
    assert(d_before == d_after);

    test_snapshot_negative_cases(snap_buf, written);

    /* Flip one byte and verify fail-closed corruption rejection preserves state. */
    zmun_ops keep = restored;
    snap_buf[written - 3u] ^= 0x55u;
    assert(zmun_load_snapshot(&restored, snap_buf, written) == ZCONTRACT_CORRUPT);
    assert(memcmp(&restored, &keep, sizeof restored) == 0);
}

static void test_winter_audio_bridge(void)
{
    static zmun_audio audio;
    static float pcm[ZMUN_AUDIO_MAX_FRAMES * 2];
    zmun_audio_input in = make_audio_input();
    zmun_audio_meters m_plow, m_rev, m_closed, m_open;

    assert(zmun_audio_init(NULL, 48000.0) == ZCONTRACT_INVALID_ARG);
    assert(zmun_audio_init(&audio, 48000.5) == ZCONTRACT_OUT_OF_RANGE);
    assert(zmun_audio_init(&audio, 48000.0) == ZCONTRACT_OK);

    /* Forward plowing on asphalt with turbo, hydraulics, blade scrape, slush & storm wind. */
    assert(zmun_audio_render(&audio, &in, pcm, 512u, &m_plow) == ZCONTRACT_OK);
    assert(m_plow.vehicle.engine_rms > 0.0f);
    assert(m_plow.world.rms > 0.0f);
    assert(m_plow.turbo_rms > 0.01f);
    assert(m_plow.hydraulic_rms > 0.01f);
    assert(m_plow.scrape_rms > 0.01f);
    assert(m_plow.beeper_rms == 0.0f);
    assert(m_plow.slush_hiss_rms > 0.01f);
    assert(m_plow.storm_wind_rms > 0.01f);
    assert(m_plow.master_peak > 0.0f && m_plow.master_peak <= 1.0f);
    for (size_t i = 0; i < 512u * 2u; ++i)
        assert(isfinite(pcm[i]) && fabsf(pcm[i]) <= 1.0f);

    /* Reverse gear engages municipal backup beeper alarm. */
    in.gear = -1;
    in.blade_contact = 0.0;
    assert(zmun_audio_render(&audio, &in, pcm, 512u, &m_rev) == ZCONTRACT_OK);
    assert(m_rev.beeper_rms > 0.05f);
    assert(m_rev.scrape_rms == 0.0f);

    /* Opening cab window raises exterior storm acoustic propagation vs closed. */
    in = make_audio_input();
    in.cab_window_open = 0.0;
    assert(zmun_audio_init(&audio, 48000.0) == ZCONTRACT_OK);
    assert(zmun_audio_render(&audio, &in, pcm, 512u, &m_closed) == ZCONTRACT_OK);

    in.cab_window_open = 1.0;
    assert(zmun_audio_init(&audio, 48000.0) == ZCONTRACT_OK);
    assert(zmun_audio_render(&audio, &in, pcm, 512u, &m_open) == ZCONTRACT_OK);
    assert(m_closed.world.rms > 0.0f);
    assert(m_open.world.rms > m_closed.world.rms);
}

static uint64_t run_golden_audio_and_ops(void)
{
    static zmun_audio audio;
    static float pcm[512 * 2];
    zmun_ops ops;
    zmun_audio_input in = make_audio_input();
    zmun_audio_meters am;
    uint32_t s0 = 0;
    uint64_t ops_d = 0;
    struct zcontract_digest comb;

    assert(zmun_ops_init(&ops, NULL) == ZCONTRACT_OK);
    zmun_segment seg = make_seg(ZMUN_PRI_HOSPITAL, 0.0, 0.0, 0.0, 400.0, 7.0, 0.25);
    assert(zmun_add_segment(&ops, &seg, &s0) == ZCONTRACT_OK);
    assert(zmun_record_pass(&ops, s0, 0.8, true, true) == ZCONTRACT_OK);
    assert(zmun_tick_ops(&ops, 5.0, 0.0001) == ZCONTRACT_OK);
    assert(zmun_ops_digest(&ops, &ops_d) == ZCONTRACT_OK);

    assert(zmun_audio_init(&audio, 48000.0) == ZCONTRACT_OK);
    assert(zmun_audio_render(&audio, &in, pcm, 512u, &am) == ZCONTRACT_OK);

    zcontract_digest_init(&comb);
    digest_u64_le(&comb, ops_d);
    digest_u64_le(&comb, am.digest);
    return zcontract_digest_finish(&comb);
}

int main(void)
{
    test_ops_fail_closed();
    test_route_missions_and_snapshot();
    test_winter_audio_bridge();

    static const uint64_t k_golden = UINT64_C(0x4f527ff0823f1870);
    uint64_t d1 = run_golden_audio_and_ops();
    uint64_t d2 = run_golden_audio_and_ops();
    assert(d1 == d2);
    assert(d1 == k_golden);
    printf("test_zmunicipal PASS digest=%016" PRIx64 "\n", d1);
    return 0;
}
