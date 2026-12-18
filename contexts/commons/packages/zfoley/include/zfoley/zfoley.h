/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZFOLEY_H
#define ZFOLEY_H

/*
 * Caller-owned modal impact and rolling-friction synthesizer.
 * Every struct below is a value type: the caller provides the storage,
 * and this library never allocates. On any error the function leaves
 * every output object byte-for-byte unchanged.
 */

#include <stddef.h>
#include <stdint.h>

enum zfl_err {
    ZFL_OK = 0,
    ZFL_INVALID_ARG = 1,
    ZFL_OUT_OF_RANGE = 2
};

enum zfl_material {
    ZFL_MAT_WOOD_LANE = 0,
    ZFL_MAT_BOWLING_PIN = 1,
    ZFL_MAT_STONE = 2,
    ZFL_MAT_METAL = 3,
    ZFL_MAT_GLASS = 4,
    ZFL_MAT_WATER_SPLASH = 5,
    ZFL_MAT_COUNT = 6
};

enum {
    ZFL_MAX_MODES = 12,
    ZFL_MAX_VOICES = 16,
    ZFL_SAMPLE_RATE_MIN = 8000,
    ZFL_SAMPLE_RATE_MAX = 96000,
    ZFL_SAMPLE_RATE_DEFAULT = 48000
};

static_assert(ZFL_MAX_MODES == 12, "modal bank capacity");
static_assert(ZFL_MAX_VOICES == 16, "voice pool capacity");

/* One damped second-order resonator, in hertz, seconds, linear gain, and Q. */
struct zfl_mode {
    float freq_hz;
    float decay_s;
    float gain;
    float q_factor;
};

struct zfl_bank {
    enum zfl_material material;
    uint32_t mode_count;
    struct zfl_mode modes[ZFL_MAX_MODES];
};

/* Impulse-excited biquad poles. The caller owns this as part of a voice. */
struct zfl_resonator {
    float a1;
    float a2;
    float z1;
    float z2;
    uint8_t active;
};

struct zfl_voice {
    struct zfl_resonator modes[ZFL_MAX_MODES];
    uint32_t mode_count;
    float click_env;
    float click_lp;
    float click_rho;
    float click_coef;
    float click_gain;
    uint32_t click_left;
    uint64_t rng;
    uint8_t active;
};

struct zfl_roll {
    float speed_mps;
    float roughness_01;
    float oil_film_01;
    float amp;
    float lp;
    float lp_coef;
    float phase;
    float inc;
    uint64_t rng;
    uint8_t active;
};

struct zfl_synth {
    uint32_t sample_rate_hz;
    uint32_t next_voice;
    struct zfl_voice voices[ZFL_MAX_VOICES];
    struct zfl_roll roll;
    uint64_t rng;
};

struct zfl_metrics {
    float rms;
    float peak;
    float zero_crossing_rate;
};

/* Copies a calibrated material bank. material must be one of the six presets. */
enum zfl_err zfl_bank_preset(enum zfl_material material, struct zfl_bank *out);

/*
 * sample_rate_hz is inclusive on [8000, 96000]. seed 0 selects a fixed
 * nonzero sequence. The recommended rate is ZFL_SAMPLE_RATE_DEFAULT.
 */
enum zfl_err zfl_synth_init(struct zfl_synth *synth, uint32_t sample_rate_hz,
                            uint64_t seed);

/*
 * Excites one voice from the material bank. impulse_ns is in (0, 1000].
 * strike_pos_01 is in [0, 1]: 0 weights the low modes, 1 weights the high
 * modes. seed_offset mixes into the per-voice micro-pitch and click noise.
 */
enum zfl_err zfl_trigger_impact(struct zfl_synth *synth, enum zfl_material material,
                                float impulse_ns, float strike_pos_01,
                                uint64_t seed_offset);

/*
 * Continuous rolling rumble. speed_mps is in [0, 100], and both surface
 * controls are in [0, 1]. Higher speed is louder and crosses surface
 * seams faster. Oil lowers the grit; roughness raises it. speed 0 is silent.
 */
enum zfl_err zfl_set_roll(struct zfl_synth *synth, float speed_mps,
                          float surface_roughness_01, float oil_film_01);

/* Soft-clipped mono float PCM in [-1, 1]. frame_count 0 is rejected. */
enum zfl_err zfl_render_mono(struct zfl_synth *synth, float *out_pcm,
                             uint32_t frame_count);

enum zfl_err zfl_measure_rms_peak(const float *pcm, uint32_t frame_count,
                                  struct zfl_metrics *out);

/*
 * FNV-1a-64 over little-endian int16 samples quantized by 32768.
 * +0 and -0 quantize to the same integer zero. Non-finite samples fail
 * and leave out_digest unchanged.
 */
enum zfl_err zfl_pcm_digest(const float *pcm, uint32_t frame_count,
                            uint64_t *out_digest);

#endif
