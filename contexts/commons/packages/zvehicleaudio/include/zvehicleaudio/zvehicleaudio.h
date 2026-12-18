/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZVEHICLEAUDIO_H
#define ZVEHICLEAUDIO_H

/* Caller-owned procedural vehicle audio. No heap use.
 * Metres, seconds, hertz, radians. Stereo frames are interleaved
 * left, right. Gear follows chassis numbering: -1 reverse, 0 neutral,
 * 1..6 forward. A 4-stroke firing frequency is
 * (rpm / 60) * (cylinders / 2). Failed calls leave every output unchanged.
 */

#include "zcontract/zcontract.h"
#include "zreverb/zreverb.h"
#include "zspataudio/zspataudio.h"
#include "ztire/ztire.h"

#include <stddef.h>
#include <stdint.h>

enum {
    ZVA_WHEELS = 4,
    ZVA_MAX_FRAMES = 1024
};

typedef enum {
    ZVA_ASPHALT = 0,
    ZVA_GRAVEL = 1,
    ZVA_WET_ASPHALT = 2,
    ZVA_DIRT = 3,
    ZVA_SNOW = 4
} zva_surface;

typedef enum {
    ZVA_CABIN_INTERIOR = 0,
    ZVA_EXTERIOR_PASSBY = 1
} zva_place;

typedef struct {
    double kappa;
    double alpha_rad;
} zva_wheel;

typedef struct {
    double sample_rate;
    double rpm;
    double throttle;
    double engine_load;
    int cylinders;
    int gear;
    double gear_ratio;
    double speed_mps;
    zva_surface surface;
    zva_place place;
    zva_wheel wheel[ZVA_WHEELS];
    zspa_v3 vehicle_pos;
    zspa_v3 vehicle_vel;
    zspa_ear ear;
} zva_drive;

typedef struct {
    float engine_rms;
    float transmission_rms;
    float tire_rms;
    float wind_rms;
    float master_peak;
    float doppler_ratio;
} zva_meters;

typedef struct {
    uint32_t magic;
    uint32_t noise;
    unsigned rate;
    int gear;
    int shift_arm;
    double engine_phase;
    double whine_phase;
    double squeal_phase;
    double limiter_phase;
    double eng_env;
    double shift_env;
    double pop_env;
    double pop_lp;
    double crunch_lp;
    double rumble_lp;
    double wind_lp;
    double wind_bp;
    double body_lp;
    ztire_state tire_state[ZVA_WHEELS];
    zreverb cabin;
    zreverb road;
} zva_synth;

/* sample_rate is an integer hertz value in [8000, 192000]. */
enum zcontract_err zvehicleaudio_init(zva_synth *synth, double sample_rate);

/* interleaved holds 2 * frames floats. frames is in 1..ZVA_MAX_FRAMES.
 * drive->sample_rate must match the rate given to init.
 */
enum zcontract_err zvehicleaudio_render(zva_synth *synth, const zva_drive *drive,
                                       float *interleaved, size_t frames,
                                       zva_meters *meters);

#endif
