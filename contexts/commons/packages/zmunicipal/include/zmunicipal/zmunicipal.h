/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZMUNICIPAL_H
#define ZMUNICIPAL_H

/* Caller-owned municipal winter operations, dispatch missions, priority route
 * planner, road-clearing percentage tracker, equipment loadout, checksummed
 * binary save/restore snapshot, and winter snowplow audio mixer bridge on top
 * of zvehicleaudio and zsoundworld. Pure ISO C23, zero heap allocation.
 * Note: zmun_audio embeds zsw_world and scratch PCM buffers; place it in
 * static or caller-owned storage rather than a small stack frame.
 */

#include "zcontract/zcontract.h"
#include "zsoundworld/zsoundworld.h"
#include "zvehicleaudio/zvehicleaudio.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum {
    ZMUN_MAX_SEGMENTS = 32,
    ZMUN_MAX_MISSIONS = 8,
    ZMUN_AUDIO_MAX_FRAMES = ZVA_MAX_FRAMES
};

typedef enum {
    ZMUN_BLADE_STRAIGHT = 0,
    ZMUN_BLADE_V_PLOW = 1,
    ZMUN_BLADE_WING = 2,
    ZMUN_BLADE_UNDERBODY = 3
} zmun_blade_type;

typedef enum {
    ZMUN_PRI_HOSPITAL = 0,
    ZMUN_PRI_ARTERIAL = 1,
    ZMUN_PRI_COLLECTOR = 2,
    ZMUN_PRI_RESIDENTIAL = 3
} zmun_priority;

typedef enum {
    ZMUN_MISSION_HOSPITAL_CORRIDOR = 0,
    ZMUN_MISSION_ARTERIAL_SWEEP = 1,
    ZMUN_MISSION_STORM_EMERGENCY = 2,
    ZMUN_MISSION_SALT_RUN = 3
} zmun_mission_kind;

typedef enum {
    ZMUN_MSTATE_PENDING = 0,
    ZMUN_MSTATE_ACTIVE = 1,
    ZMUN_MSTATE_COMPLETE = 2,
    ZMUN_MSTATE_FAILED = 3
} zmun_mission_state;

typedef struct {
    double swath_width_m;
    double clear_efficiency;
    double scrape_factor;
    double hydraulic_load;
} zmun_blade_profile;

typedef struct {
    zmun_blade_type blade_type;
    double salt_rate_kg_km;
    double hopper_capacity_kg;
    double hopper_kg;
    bool brine_prewet;
    bool spreader_active;
} zmun_loadout;

typedef struct {
    uint32_t id;
    zmun_priority priority;
    double x0;
    double z0;
    double x1;
    double z1;
    double length_m;
    double width_m;
    double snow_depth_m;
    double cleared_frac;
    double salted_frac;
    double target_clear_frac;
    uint32_t passes;
} zmun_segment;

typedef struct {
    uint32_t id;
    zmun_mission_kind kind;
    uint32_t segment_mask;
    double target_clear_pct;
    double time_limit_s;
    double elapsed_s;
    double payout_credits;
    zmun_mission_state state;
} zmun_mission;

typedef struct {
    uint32_t segment_ids[ZMUN_MAX_SEGMENTS];
    uint32_t count;
    double total_distance_m;
    double est_salt_kg;
    double est_time_s;
} zmun_route_plan;

typedef struct {
    double overall_clear_pct;
    double priority_clear_pct;
    double salt_coverage_pct;
    double total_plowed_m;
    double total_salt_kg;
    double budget_credits;
    uint32_t segments_cleared;
    uint32_t segments_total;
    uint32_t missions_active;
    uint32_t missions_complete;
    uint32_t missions_failed;
} zmun_progress;

typedef struct {
    uint32_t magic;
    uint32_t segment_count;
    uint32_t mission_count;
    uint64_t tick_count;
    double storm_accum_mps;
    double total_plowed_m;
    double total_salt_kg;
    double budget_credits;
    zmun_loadout loadout;
    zmun_segment segments[ZMUN_MAX_SEGMENTS];
    zmun_mission missions[ZMUN_MAX_MISSIONS];
} zmun_ops;

typedef struct {
    double diesel_rpm;
    double throttle;
    double engine_load;
    double turbo_boost;
    int gear;
    double gear_ratio;
    double speed_mps;
    double wheel_slip[ZVA_WHEELS];
    double hydraulic_demand;
    double blade_contact;
    double blade_downforce;
    zmun_blade_type blade_type;
    bool blade_on_asphalt;
    bool backup_alarm_force;
    double slush_depth;
    double storm_wind_mps;
    double wind_gust;
    double cab_window_open;
    zva_place listen_place;
} zmun_audio_input;

typedef struct {
    zva_meters vehicle;
    zsw_meters world;
    float turbo_rms;
    float hydraulic_rms;
    float scrape_rms;
    float beeper_rms;
    float slush_hiss_rms;
    float storm_wind_rms;
    float master_peak;
    uint64_t digest;
} zmun_audio_meters;

typedef struct {
    uint32_t magic;
    double sample_rate;
    uint32_t noise_state;
    uint32_t sw_portal_id;
    uint32_t sw_engine_id;
    uint32_t sw_storm_id;
    double turbo_phase;
    double hyd_phase;
    double scrape_phase_a;
    double scrape_phase_b;
    double beep_tone_phase;
    double beep_gate_phase;
    double wind_phase;
    double scrape_bp;
    double scrape_lp;
    double slush_hp;
    double slush_prev;
    double wind_lp;
    double cab_lp_l;
    double cab_lp_r;
    zva_synth va;
    zsw_world sw;
    float va_buf[ZMUN_AUDIO_MAX_FRAMES * 2];
    double sw_buf[ZMUN_AUDIO_MAX_FRAMES * 2];
} zmun_audio;

enum zcontract_err zmun_blade_spec(zmun_blade_type type, zmun_blade_profile *out);
enum zcontract_err zmun_ops_init(zmun_ops *ops, const zmun_loadout *loadout);
enum zcontract_err zmun_set_loadout(zmun_ops *ops, const zmun_loadout *loadout);
enum zcontract_err zmun_refill_hopper(zmun_ops *ops, double add_kg);
enum zcontract_err zmun_add_segment(zmun_ops *ops, const zmun_segment *seg, uint32_t *out_id);
enum zcontract_err zmun_add_mission(zmun_ops *ops, const zmun_mission *mission, uint32_t *out_id);
enum zcontract_err zmun_accept_mission(zmun_ops *ops, uint32_t mission_id);
enum zcontract_err zmun_record_pass(zmun_ops *ops, uint32_t segment_id,
                                    double coverage_frac, bool blade_down, bool spread_salt);
enum zcontract_err zmun_tick_ops(zmun_ops *ops, double dt_s, double snowfall_mps);
enum zcontract_err zmun_plan_route(const zmun_ops *ops, double start_x, double start_z,
                                   uint32_t segment_mask, zmun_route_plan *out);
enum zcontract_err zmun_get_progress(const zmun_ops *ops, zmun_progress *out);
enum zcontract_err zmun_ops_digest(const zmun_ops *ops, uint64_t *out);

size_t zmun_snapshot_size(void);
enum zcontract_err zmun_save_snapshot(const zmun_ops *ops, uint8_t *buf,
                                      size_t capacity, size_t *out_written);
enum zcontract_err zmun_load_snapshot(zmun_ops *ops, const uint8_t *buf, size_t size);

enum zcontract_err zmun_audio_init(zmun_audio *audio, double sample_rate);
enum zcontract_err zmun_audio_render(zmun_audio *audio, const zmun_audio_input *in,
                                     float *interleaved, size_t frames,
                                     zmun_audio_meters *meters);

#endif
