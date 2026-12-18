/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zfl_internal.h"

#include "zcontract/zcontract.h"

#include <string.h>

static int rate_ok(uint32_t rate)
{
    return rate >= (uint32_t)ZFL_SAMPLE_RATE_MIN &&
           rate <= (uint32_t)ZFL_SAMPLE_RATE_MAX;
}

enum zfl_err zfl_synth_init(struct zfl_synth *synth, uint32_t sample_rate_hz,
                            uint64_t seed)
{
    if (!synth)
        return ZFL_INVALID_ARG;
    if (!rate_ok(sample_rate_hz))
        return ZFL_OUT_OF_RANGE;
    memset(synth, 0, sizeof *synth);
    synth->sample_rate_hz = sample_rate_hz;
    synth->rng = seed ? seed : UINT64_C(0xC0FFEE123456789);
    return ZFL_OK;
}

static enum zfl_err impact_args(const struct zfl_synth *synth,
                                enum zfl_material material, float impulse_ns,
                                float strike_pos_01)
{
    if (!synth)
        return ZFL_INVALID_ARG;
    if ((unsigned)material >= (unsigned)ZFL_MAT_COUNT)
        return ZFL_OUT_OF_RANGE;
    if (!zcontract_si_finite_dt((double)impulse_ns) || impulse_ns > 1000.0f)
        return ZFL_OUT_OF_RANGE;
    if (!zfl_finite_f(strike_pos_01) || strike_pos_01 < 0.0f || strike_pos_01 > 1.0f)
        return ZFL_OUT_OF_RANGE;
    if (!rate_ok(synth->sample_rate_hz))
        return ZFL_OUT_OF_RANGE;
    return ZFL_OK;
}

static float strike_weight(uint32_t index, uint32_t count, float pos)
{
    float span = count <= 1u ? 0.0f : (float)index / (float)(count - 1u);
    float edge = (1.0f - pos) * (1.0f - span) + pos * span;
    return 0.45f + 0.55f * edge;
}

static enum zfl_err arm_mode(struct zfl_resonator *dst, const struct zfl_mode *mode,
                             float sample_rate, float amp, uint64_t *rng)
{
    uint64_t raw;
    int detune;
    double freq;
    double nyquist;
    double omega;
    double sn;
    double cs;
    double radius;
    float q_norm;
    float gained;
    raw = zfl_splitmix(rng);
    detune = (int)(raw & 2047u) - 1024;
    freq = (double)mode->freq_hz * (1.0 + (double)detune * (0.012 / 1024.0));
    nyquist = 0.45 * (double)sample_rate;
    if (!zfl_finite_f(mode->freq_hz) || !zfl_finite_f(mode->decay_s) ||
        !zfl_finite_f(mode->gain) || !zfl_finite_f(mode->q_factor))
        return ZFL_OUT_OF_RANGE;
    if (!(mode->freq_hz > 0.0f) || !(mode->decay_s > 0.0f) || !(mode->q_factor > 0.0f))
        return ZFL_OUT_OF_RANGE;
    if (!(freq > 20.0) || !(freq < nyquist)) {
        dst->active = 0;
        return ZFL_OK;
    }
    omega = 6.28318530717958647692 * freq / (double)sample_rate;
    zfl_sincos(omega, &sn, &cs);
    radius = zfl_exp_neg(1.0 / ((double)mode->decay_s * (double)sample_rate));
    if (!(radius < 0.999999))
        radius = 0.999999;
    q_norm = mode->q_factor / (mode->q_factor + 12.0f);
    gained = amp * mode->gain * (0.12f * (0.7f + 0.3f * q_norm));
    dst->a1 = (float)(-2.0 * radius * cs);
    dst->a2 = (float)(radius * radius);
    dst->z1 = gained;
    dst->z2 = 0.0f;
    dst->active = 1;
    return ZFL_OK;
}

static void arm_click(struct zfl_voice *voice, const struct zfl_click_spec *click,
                      float sample_rate, float scale)
{
    float burst_s = click->burst_ms * 0.001f;
    uint32_t left = (uint32_t)(burst_s * sample_rate + 0.5f);
    if (left < 1u)
        left = 1u;
    if (left > 8000u)
        left = 8000u;
    voice->click_left = left;
    voice->click_env = 1.0f;
    voice->click_rho = (float)zfl_exp_neg(3.0 / ((double)burst_s * (double)sample_rate));
    voice->click_coef = click->lp_coef;
    voice->click_gain = scale * click->click_gain;
}

enum zfl_err zfl_trigger_impact(struct zfl_synth *synth, enum zfl_material material,
                                float impulse_ns, float strike_pos_01,
                                uint64_t seed_offset)
{
    enum zfl_err err;
    struct zfl_bank bank;
    struct zfl_click_spec click;
    struct zfl_voice voice;
    uint64_t master;
    uint64_t voice_rng;
    float scale;
    float sample_rate;
    uint32_t i;
    uint32_t slot;
    err = impact_args(synth, material, impulse_ns, strike_pos_01);
    if (err != ZFL_OK)
        return err;
    err = zfl_bank_preset(material, &bank);
    if (err != ZFL_OK)
        return err;
    err = zfl_click_for(material, &click);
    if (err != ZFL_OK)
        return err;
    if (bank.mode_count > ZFL_MAX_MODES)
        return ZFL_OUT_OF_RANGE;
    memset(&voice, 0, sizeof voice);
    master = synth->rng;
    voice_rng = master ^ seed_offset;
    if (voice_rng == 0u)
        voice_rng = UINT64_C(0x9E3779B97F4A7C15);
    zfl_splitmix(&master);
    scale = impulse_ns * (1.0f / 1000.0f);
    sample_rate = (float)synth->sample_rate_hz;
    for (i = 0; i < bank.mode_count; i++) {
        float weight = strike_weight(i, bank.mode_count, strike_pos_01);
        err = arm_mode(&voice.modes[i], &bank.modes[i], sample_rate,
                       scale * weight, &voice_rng);
        if (err != ZFL_OK)
            return err;
    }
    voice.mode_count = bank.mode_count;
    voice.rng = voice_rng;
    arm_click(&voice, &click, sample_rate, scale);
    voice.active = 1;
    slot = synth->next_voice;
    if (slot >= ZFL_MAX_VOICES)
        slot = 0;
    synth->voices[slot] = voice;
    synth->next_voice = slot + 1u;
    if (synth->next_voice >= ZFL_MAX_VOICES)
        synth->next_voice = 0;
    synth->rng = master;
    return ZFL_OK;
}

static int unit_interval(float x)
{
    if (!zfl_finite_f(x) || x < 0.0f || x > 1.0f)
        return 0;
    return 1;
}

static enum zfl_err roll_args(float speed_mps, float roughness, float oil)
{
    if (!zfl_finite_f(speed_mps) || speed_mps < 0.0f || speed_mps > 100.0f)
        return ZFL_OUT_OF_RANGE;
    if (!unit_interval(roughness) || !unit_interval(oil))
        return ZFL_OUT_OF_RANGE;
    return ZFL_OK;
}

enum zfl_err zfl_set_roll(struct zfl_synth *synth, float speed_mps,
                          float surface_roughness_01, float oil_film_01)
{
    enum zfl_err err;
    struct zfl_roll roll;
    float grit;
    float seam_hz;
    float max_hz;
    if (!synth)
        return ZFL_INVALID_ARG;
    err = roll_args(speed_mps, surface_roughness_01, oil_film_01);
    if (err != ZFL_OK)
        return err;
    if (!rate_ok(synth->sample_rate_hz))
        return ZFL_OUT_OF_RANGE;
    memset(&roll, 0, sizeof roll);
    grit = surface_roughness_01 * (1.0f - 0.72f * oil_film_01);
    roll.speed_mps = speed_mps;
    roll.roughness_01 = surface_roughness_01;
    roll.oil_film_01 = oil_film_01;
    roll.amp = speed_mps * (0.010f + 0.020f * grit);
    roll.lp_coef = 0.08f + 0.40f * grit;
    if (roll.lp_coef > 0.9f)
        roll.lp_coef = 0.9f;
    seam_hz = speed_mps * (1.0f / 0.027f);
    max_hz = (float)synth->sample_rate_hz * 0.45f;
    if (seam_hz > max_hz)
        seam_hz = max_hz;
    roll.inc = seam_hz / (float)synth->sample_rate_hz;
    roll.rng = synth->rng ^ UINT64_C(0xA5A5A5A5A5A5A5A5);
    if (roll.rng == 0u)
        roll.rng = 1u;
    roll.active = 1;
    synth->roll = roll;
    return ZFL_OK;
}

static float mode_tick(struct zfl_resonator *mode)
{
    float y;
    float pole;
    float loss;
    if (!mode->active)
        return 0.0f;
    y = mode->z1;
    pole = (-mode->a1) * mode->z1;
    loss = mode->a2 * mode->z2;
    mode->z2 = zfl_flush(mode->z1);
    mode->z1 = zfl_flush(pole - loss);
    return zfl_flush(y);
}

static float click_tick(struct zfl_voice *voice)
{
    float noise;
    if (voice->click_left == 0u)
        return 0.0f;
    noise = zfl_unit_signed(&voice->rng);
    voice->click_env = zfl_flush(voice->click_env * voice->click_rho);
    voice->click_lp = zfl_flush(voice->click_lp +
                                voice->click_coef * (noise * voice->click_env - voice->click_lp));
    voice->click_left -= 1u;
    return zfl_flush(voice->click_lp * voice->click_gain);
}

static float voice_tick(struct zfl_voice *voice)
{
    float acc;
    uint32_t n;
    uint32_t i;
    if (!voice->active)
        return 0.0f;
    n = voice->mode_count;
    if (n > ZFL_MAX_MODES)
        n = ZFL_MAX_MODES;
    acc = click_tick(voice);
    for (i = 0; i < n; i++)
        acc += mode_tick(&voice->modes[i]);
    return acc;
}

static float roll_tick(struct zfl_roll *roll)
{
    float noise;
    float high;
    float grit;
    float mixed;
    float tone;
    if (!roll->active || !(roll->amp > 0.0f))
        return 0.0f;
    noise = zfl_unit_signed(&roll->rng);
    roll->lp = zfl_flush(roll->lp + roll->lp_coef * (noise - roll->lp));
    high = noise - roll->lp;
    grit = roll->roughness_01 * (1.0f - roll->oil_film_01);
    mixed = roll->lp * (1.0f - 0.55f * grit) + high * grit;
    tone = zfl_sine_cycle(roll->phase);
    roll->phase += roll->inc;
    if (roll->phase >= 1.0f)
        roll->phase -= 1.0f;
    tone *= 1.0f - 0.8f * roll->oil_film_01;
    return zfl_flush(roll->amp * (0.82f * mixed + 0.30f * tone));
}

static enum zfl_err render_args(struct zfl_synth *synth, float *out, uint32_t frames)
{
    size_t bytes = 0;
    if (!synth || !out || frames == 0u)
        return ZFL_INVALID_ARG;
    if (!zfl_pcm_bytes(frames, &bytes))
        return ZFL_OUT_OF_RANGE;
    if (zfl_overlap(synth, sizeof *synth, out, bytes))
        return ZFL_INVALID_ARG;
    if (!rate_ok(synth->sample_rate_hz))
        return ZFL_OUT_OF_RANGE;
    return ZFL_OK;
}

enum zfl_err zfl_render_mono(struct zfl_synth *synth, float *out_pcm,
                             uint32_t frame_count)
{
    enum zfl_err err;
    uint32_t frame;
    err = render_args(synth, out_pcm, frame_count);
    if (err != ZFL_OK)
        return err;
    for (frame = 0; frame < frame_count; frame++) {
        float acc = roll_tick(&synth->roll);
        uint32_t voice;
        for (voice = 0; voice < ZFL_MAX_VOICES; voice++)
            acc += voice_tick(&synth->voices[voice]);
        out_pcm[frame] = zfl_flush(zfl_soft(acc));
    }
    return ZFL_OK;
}
