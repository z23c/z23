/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
/* Purpose: real-time 48 kHz stereo procedural flight audio engine (Win32 waveOut / Linux ALSA dlopen). */
#include "sky_combat/openworld_redshift_rt_audio.h"

#include <math.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <mmsystem.h>
#else
#include <dlfcn.h>
#include <pthread.h>
#endif

enum {
    RT_AUDIO_RATE = 48000,
    RT_AUDIO_CHANNELS = 2,
    RT_BUF_FRAMES = 960,       /* 20 ms per buffer at 48 kHz */
    RT_WIN_BUFS = 4,           /* 80 ms total jitter cushion */
    RT_ARCH_HISTORY = 4096,    /* power-of-2 stereo delay buffer (~85 ms) */
    RT_ARCH_MASK = RT_ARCH_HISTORY - 1,
    RT_RING_VOICES = 2,
    RT_RING_QUEUE_CAP = 8,
    RT_RELOAD_SAMPLES = RT_AUDIO_RATE * 9 / 100, /* 90 ms crystalline cue */
    RT_CUSTOM_SFX_MAX_FRAMES = RT_AUDIO_RATE * 2, /* 2.0 s max (<= 768 KB) */
    RT_SFX_MIN_RATE = 8000,
    RT_SFX_MAX_RATE = 192000,
};

static const double rt_tau = 6.2831853071795864769;
static const double rt_peak_limit = 0.8413951416451951; /* -1.5 dBFS */

struct rt_stereo {
    double left;
    double right;
};

struct rt_bandpass {
    double b;
    double a1;
    double a2;
    double z1;
    double z2;
};

struct rt_radial {
    double crank;
    unsigned stroke;
    double next_fire;
    double pending;
    double pressure;
    double attack;
    double chest;
    double chest_dc;
    struct rt_bandpass manifold;
    struct rt_bandpass valves;
};

struct rt_airflow {
    double low;
    double middle;
    double upper;
};

struct rt_airframe {
    struct rt_radial radial;
    struct rt_airflow wind[2];
    struct rt_bandpass cockpit_res;
    double wire_phase;
    double cockpit;
    double arch;
    double valley;
    double rpm;
    double speed;
    double power;
    double boost;
    double canopy_lp1[2];
    double canopy_lp2[2];
    double stone_lp[2];
    double valley_lp[2];
    float history[RT_ARCH_HISTORY][2];
    int cursor;
};

struct rt_pass_audio {
    struct rt_radial engine;
    double doppler;
    double pan;
    double gain;
    double rush;
};

struct rt_steam_audio {
    double time;
    double doppler;
    double pan;
    double gain;
    struct rt_airflow exhaust;
    struct rt_bandpass chest;
};

struct rt_ring_voice {
    int remaining;
    int total;
    double base_hz;
    bool bullseye;
    bool custom;
    int custom_pos;
    double custom_gain;
    double low;
    double high;
};

struct rt_reload_voice {
    int remaining;
    bool ok;
};

struct rt_ring_event {
    int combo;
    bool bullseye;
};

struct rt_dsp {
    uint32_t seed;
    bool seeded;
    double sim_time;
    double master_env;
    double dc[2];
    struct rt_airframe player;
    struct rt_pass_audio rival;
    struct rt_steam_audio train;
    struct rt_ring_voice rings[RT_RING_VOICES];
    int next_ring_voice;
    struct rt_reload_voice reload;
    float *custom_sfx;
    int custom_sfx_frames;
};

struct rt_block_ctrl {
    struct rs_rt_audio_snap snap;
    double rival_doppler;
    double train_doppler;
    struct rt_ring_event ring_events[RT_RING_QUEUE_CAP];
    int ring_count;
    bool has_reload;
    bool reload_ok;
};

static double rt_clamp(double x, double lo, double hi)
{
    if (!isfinite(x))
        return lo;
    return fmin(hi, fmax(lo, x));
}

static double rt_clean_sample(float x)
{
    double v = (double)x;
    if (!isfinite(v))
        return 0.0;
    return fmin(1.0, fmax(-1.0, v));
}

static double rt_lerp(double a, double b, double t)
{
    return a + (b - a) * t;
}

static double rt_smooth(double x)
{
    return x * x * (3.0 - 2.0 * x);
}

static double rt_ramp(double t, double from, double to)
{
    return rt_smooth(rt_clamp((t - from) / (to - from), 0.0, 1.0));
}

static double rt_pulse(double t, double a, double b, double c, double d)
{
    return rt_ramp(t, a, b) * (1.0 - rt_ramp(t, c, d));
}

static double rt_wave(double phase)
{
    return sin(rt_tau * phase);
}

static double rt_noise(struct rt_dsp *dsp)
{
    dsp->seed = dsp->seed * UINT32_C(1664525) + UINT32_C(1013904223);
    return (double)dsp->seed / 2147483648.0 - 1.0;
}

static double rt_lp(double *state, double sample, double coeff)
{
    *state += coeff * (sample - *state);
    return *state;
}

static struct rt_bandpass rt_make_bandpass(double hz, double q)
{
    double w = rt_tau * hz / (double)RT_AUDIO_RATE;
    double alpha = sin(w) / (2.0 * q);
    return (struct rt_bandpass){
        .b = alpha / (1.0 + alpha),
        .a1 = -2.0 * cos(w) / (1.0 + alpha),
        .a2 = (1.0 - alpha) / (1.0 + alpha),
    };
}

static double rt_band_sample(struct rt_bandpass *band, double input)
{
    double out = band->b * input + band->z1;
    band->z1 = band->z2 - band->a1 * out;
    band->z2 = -band->b * input - band->a2 * out;
    return out;
}

static struct rt_radial rt_make_radial(double crank)
{
    return (struct rt_radial){
        .crank = crank,
        .next_fire = crank,
        .manifold = rt_make_bandpass(110.0, 0.68),
        .valves = rt_make_bandpass(915.0, 1.1),
    };
}

static double rt_radial_sample(struct rt_radial *eng, double hz, double power, double n)
{
    /* 9-cylinder radial firing order 1-3-5-7-9-2-4-6-8 (once per 2 crank revs). */
    static const double timing[9] = {0.0, 0.009, -0.013, 0.007, -0.004,
                                     0.014, -0.008, 0.005, -0.011};
    static const double strength[9] = {1.12, 0.92, 1.04, 0.81, 1.16,
                                       0.96, 1.08, 0.86, 1.02};
    double advance = hz / (double)RT_AUDIO_RATE;
    double strike = eng->pending;
    eng->pending = 0.0;
    if (eng->crank + advance > eng->next_fire) {
        unsigned cyl = eng->stroke % 9u;
        double impulse = strength[cyl] * (0.61 + 0.68 * power) * (1.0 + 0.055 * n);
        double frac = rt_clamp((eng->next_fire - eng->crank) / advance, 0.0, 1.0);
        strike += impulse * (1.0 - frac);
        eng->pending = impulse * frac;
        ++eng->stroke;
        eng->next_fire += 2.0 / 9.0 + timing[eng->stroke % 9u] - timing[cyl];
    }
    eng->crank += advance;
    eng->pressure = 0.985 * eng->pressure + strike;
    eng->attack = 0.77 * eng->attack + strike;
    double exhaust = eng->pressure - eng->attack;
    double chest = rt_lp(&eng->chest, exhaust, 0.0084);
    double rumble = chest - rt_lp(&eng->chest_dc, exhaust, 0.0013);
    double manifold = rt_band_sample(&eng->manifold, exhaust + 0.16 * n * exhaust);
    double tappets = rt_band_sample(&eng->valves, strike + 0.070 * exhaust * n);
    return 0.76 * manifold + 0.68 * rumble + 0.27 * tappets;
}

static double rt_wind_band(struct rt_airflow *air, double n)
{
    double low = rt_lp(&air->low, n, 0.007);
    double mid = rt_lp(&air->middle, n, 0.043);
    double hi = rt_lp(&air->upper, n, 0.15);
    return 0.77 * (mid - low) + 0.20 * (hi - mid);
}

static struct rs_rt_audio_snap rt_sanitize_snap(const struct rs_rt_audio_snap *in)
{
    struct rs_rt_audio_snap s = {0};
    if (!in)
        return s;
    s.time_sec = (float)rt_clamp((double)in->time_sec, 0.0, 1.0e8);
    s.speed_mps = (float)rt_clamp((double)in->speed_mps, 0.0, 160.0);
    s.throttle = (float)rt_clamp((double)in->throttle, 0.0, 1.0);
    s.altitude_m = (float)rt_clamp((double)in->altitude_m, 0.0, 8000.0);
    s.dive = (float)rt_clamp((double)in->dive, 0.0, 1.0);
    s.boost = (float)rt_clamp((double)in->boost, 0.0, 1.0);
    s.cockpit = (float)rt_clamp((double)in->cockpit, 0.0, 1.0);
    s.arch_wet = (float)rt_clamp((double)in->arch_wet, 0.0, 1.0);
    s.valley_wet = (float)rt_clamp((double)in->valley_wet, 0.0, 1.0);
    s.rival_dist_m = (float)rt_clamp((double)in->rival_dist_m, 0.0, 10000.0);
    s.rival_pan = (float)rt_clamp((double)in->rival_pan, -1.0, 1.0);
    s.rival_gain = (float)rt_clamp((double)in->rival_gain, 0.0, 1.0);
    s.train_dist_m = (float)rt_clamp((double)in->train_dist_m, 0.0, 10000.0);
    s.train_pan = (float)rt_clamp((double)in->train_pan, -1.0, 1.0);
    s.train_gain = (float)rt_clamp((double)in->train_gain, 0.0, 1.0);
    s.active = in->active;
    s.muted = in->muted;
    return s;
}

static void rt_dsp_init(struct rt_dsp *dsp)
{
    memset(dsp, 0, sizeof(*dsp));
    dsp->seed = UINT32_C(237);
    dsp->player.radial = rt_make_radial(0.0);
    dsp->player.cockpit_res = rt_make_bandpass(185.0, 1.35);
    dsp->player.rpm = 18.0;
    dsp->player.speed = 48.0;
    dsp->player.power = 0.7;
    dsp->rival.engine = rt_make_radial(0.37);
    dsp->rival.doppler = 1.0;
    dsp->train.doppler = 1.0;
    dsp->train.chest = rt_make_bandpass(78.0, 0.74);
}

static void rt_dsp_seed_from_snap(struct rt_dsp *dsp, const struct rs_rt_audio_snap *s)
{
    double target_hz = rt_clamp(15.5 + 10.5 * (double)s->throttle +
                                    0.094 * ((double)s->speed_mps - 38.0) +
                                    4.2 * (double)s->boost,
                                10.0, 38.0);
    dsp->sim_time = (double)s->time_sec;
    dsp->player.speed = (double)s->speed_mps;
    dsp->player.power = (double)s->throttle;
    dsp->player.boost = (double)s->boost;
    dsp->player.cockpit = (double)s->cockpit;
    dsp->player.arch = (double)s->arch_wet;
    dsp->player.valley = (double)s->valley_wet;
    dsp->player.rpm = target_hz;
    dsp->rival.pan = (double)s->rival_pan;
    dsp->rival.gain = (double)s->rival_gain;
    dsp->train.pan = (double)s->train_pan;
    dsp->train.gain = (double)s->train_gain;
    dsp->seeded = true;
}

static void rt_add_positioned(struct rt_stereo *mix, double pan, double gain, double sample)
{
    double p = rt_clamp(pan, -0.96, 0.96);
    double left = sqrt(0.5 * (1.0 - p));
    double right = sqrt(0.5 * (1.0 + p));
    mix->left += sample * gain * left;
    mix->right += sample * gain * right;
}

static void rt_airframe_sample(struct rt_dsp *dsp, const struct rs_rt_audio_snap *s,
                               struct rt_stereo *engine_out, struct rt_stereo *air_out,
                               double *cockpit_out)
{
    struct rt_airframe *air = &dsp->player;
    double n = rt_noise(dsp);
    double power = rt_lp(&air->power, (double)s->throttle, 0.004);
    double boost = rt_lp(&air->boost, (double)s->boost, 0.003);
    double speed = rt_lp(&air->speed, (double)s->speed_mps, 0.004);
    double cockpit = rt_lp(&air->cockpit, (double)s->cockpit, 0.0012);
    double target_hz = rt_clamp(15.5 + 10.5 * power + 0.094 * (speed - 38.0) + 4.2 * boost,
                                10.0, 38.0);
    double rpm = rt_lp(&air->rpm, target_hz, 0.003);
    double eng = rt_radial_sample(&air->radial, rpm, rt_clamp(power + 0.25 * boost, 0.0, 1.25), n);
    eng += 0.22 * boost * tanh(1.6 * eng);

    double prop2 = rt_wave(2.0 * air->radial.crank);
    double blade = 0.5 + 0.5 * prop2;
    double shimmer4 = rt_wave(4.0 * air->radial.crank + 0.35);
    double chop = (0.42 * prop2 + 0.67 * blade * blade * blade - 0.21 + 0.14 * shimmer4) *
                  (0.21 + 0.25 * power) * (0.65 + 0.40 * cockpit + 0.55 * boost);

    double density = exp(-rt_clamp((double)s->altitude_m, 0.0, 8000.0) / 8400.0);
    double flow = speed / 65.0;
    double dive = (double)s->dive;
    double slip = flow * flow * density * (1.0 + 0.5 * dive);
    double wire = rt_ramp(speed, 55.0, 86.0) * (0.30 + 0.70 * dive) + 0.45 * boost;
    double wire_hz = rt_lerp(420.0, 780.0, rt_clamp((speed - 55.0) / 65.0 + 0.24 * boost, 0.0, 1.0));
    air->wire_phase += wire_hz / (double)RT_AUDIO_RATE;
    if (air->wire_phase >= 1.0)
        air->wire_phase -= 1.0;
    double rigging = 0.050 * wire * rt_wave(air->wire_phase) * (0.8 + 0.2 * n);

    double wl = rt_wind_band(&air->wind[0], n);
    double wr = rt_wind_band(&air->wind[1], rt_noise(dsp));
    double flow_lvl = slip * (0.58 - 0.16 * cockpit + 0.36 * boost);
    double wash = 0.12 * (1.0 + 0.65 * cockpit + boost) * blade * blade;

    double intimacy = 1.0 + 0.10 * cockpit;
    double res = rt_band_sample(&air->cockpit_res, eng + chop) * 0.18 * cockpit;
    double center = (eng + chop) * intimacy + res;
    engine_out->left = center;
    engine_out->right = center;
    air_out->left = rigging + (flow_lvl + wash) * wl;
    air_out->right = rigging + (flow_lvl + wash) * wr;
    *cockpit_out = cockpit;
}

static void rt_rival_sample(struct rt_stereo *mix, struct rt_pass_audio *rival,
                            const struct rs_rt_audio_snap *s, double doppler_target, double n)
{
    double doppler = rt_lp(&rival->doppler, rt_clamp(doppler_target, 0.65, 1.55), 0.003);
    double pan = rt_lp(&rival->pan, (double)s->rival_pan, 0.004);
    double gain = rt_lp(&rival->gain, (double)s->rival_gain, 0.004);
    if (gain < 1.0e-5)
        return;
    double roar = rt_radial_sample(&rival->engine, 28.0 * doppler, 0.86, n);
    double blade = rt_wave(2.0 * rival->engine.crank);
    double wash = rt_lp(&rival->rush, n, 0.045);
    double prox = 1.0 - rt_ramp((double)s->rival_dist_m, 8.0, 100.0);
    double sig = 0.79 * roar + 0.22 * blade + prox * wash * (0.55 + 0.21 * blade);
    rt_add_positioned(mix, pan, gain, sig);
}

static void rt_train_sample(struct rt_stereo *mix, struct rt_steam_audio *train,
                            const struct rs_rt_audio_snap *s, double doppler_target,
                            double now, double n)
{
    double doppler = rt_lp(&train->doppler, rt_clamp(doppler_target, 0.65, 1.55), 0.003);
    train->time += doppler / (double)RT_AUDIO_RATE;
    double pan = rt_lp(&train->pan, (double)s->train_pan, 0.004);
    double gain = rt_lp(&train->gain, (double)s->train_gain, 0.004);
    if (gain < 1.0e-5)
        return;
    double wheel = train->time * 1.92;
    double beat = 0.5 + 0.5 * rt_wave(4.0 * wheel + 0.031 * rt_wave(wheel));
    double chuff = beat * beat * beat * (1.0 + 0.24 * rt_wave(wheel));
    double steam = rt_wind_band(&train->exhaust, n);
    double bed = chuff * (1.65 * steam + 1.75 * rt_band_sample(&train->chest, n));
    double wcyc = fmod(fmax(0.0, now), 37.5);
    double env = rt_pulse(wcyc, 14.51, 14.88, 16.52, 17.02);
    double pipe = rt_wave(281.0 * train->time) + 0.71 * rt_wave(352.0 * train->time) +
                  0.13 * rt_wave(562.0 * train->time) + 0.10 * rt_wave(704.0 * train->time);
    rt_add_positioned(mix, pan, gain, bed + 0.32 * env * (pipe + steam));
}

static void rt_canopy_filter(struct rt_airframe *air, struct rt_stereo *ambient, double cockpit)
{
    /* 2-stage ~2.2 kHz low-pass canopy attenuation + subtle stereo narrowing. */
    const double alpha = 0.250;
    double fl1 = rt_lp(&air->canopy_lp1[0], ambient->left, alpha);
    double fl2 = rt_lp(&air->canopy_lp2[0], fl1, alpha);
    double fr1 = rt_lp(&air->canopy_lp1[1], ambient->right, alpha);
    double fr2 = rt_lp(&air->canopy_lp2[1], fr1, alpha);
    double mid = 0.5 * (fl2 + fr2);
    double narrow = 0.25 * cockpit;
    double in_l = rt_lerp(fl2, mid, narrow) * 0.78;
    double in_r = rt_lerp(fr2, mid, narrow) * 0.78;
    ambient->left = rt_lerp(ambient->left, in_l, cockpit);
    ambient->right = rt_lerp(ambient->right, in_r, cockpit);
}

static void rt_masonry_reverb(struct rt_airframe *air, struct rt_stereo *mix,
                              double arch_target, double valley_target)
{
    double arch_wet = rt_lp(&air->arch, arch_target, 0.002);
    double valley_wet = rt_lp(&air->valley, valley_target, 0.002);
    int pos = air->cursor;

    /* Viaduct stone arch taps: 19/27 ms side walls, 37/49 ms far wall. */
    int t_l = (pos - 912) & RT_ARCH_MASK;
    int t_r = (pos - 1296) & RT_ARCH_MASK;
    int t_fl = (pos - 1776) & RT_ARCH_MASK;
    int t_fr = (pos - 2352) & RT_ARCH_MASK;
    double echo_l = 0.64 * (double)air->history[t_l][0] + 0.36 * (double)air->history[t_fr][1];
    double echo_r = 0.64 * (double)air->history[t_r][1] + 0.36 * (double)air->history[t_fl][0];
    double stone_l = rt_lp(&air->stone_lp[0], echo_l, 0.17);
    double stone_r = rt_lp(&air->stone_lp[1], echo_r, 0.17);

    /* Valley/river open reflection taps: 61/77 ms softer return. */
    int v_l = (pos - 2928) & RT_ARCH_MASK;
    int v_r = (pos - 3696) & RT_ARCH_MASK;
    double val_l = rt_lp(&air->valley_lp[0],
                         0.62 * (double)air->history[v_l][0] + 0.38 * (double)air->history[v_r][1],
                         0.095);
    double val_r = rt_lp(&air->valley_lp[1],
                         0.62 * (double)air->history[v_r][1] + 0.38 * (double)air->history[v_l][0],
                         0.095);

    double write_l = rt_clamp(mix->left + 0.28 * arch_wet * stone_r, -4.0, 4.0);
    double write_r = rt_clamp(mix->right + 0.28 * arch_wet * stone_l, -4.0, 4.0);
    air->history[pos][0] = (float)write_l;
    air->history[pos][1] = (float)write_r;

    mix->left += 0.52 * arch_wet * stone_l + 0.26 * valley_wet * val_l;
    mix->right += 0.52 * arch_wet * stone_r + 0.26 * valley_wet * val_r;
    air->cursor = (pos + 1) & RT_ARCH_MASK;
}

static float *rt_dsp_swap_ring_sfx(struct rt_dsp *dsp, float *samples, int frames)
{
    float *old = dsp->custom_sfx;
    dsp->custom_sfx = samples;
    dsp->custom_sfx_frames = frames;
    for (int i = 0; i < RT_RING_VOICES; ++i) {
        if (dsp->rings[i].custom) {
            dsp->rings[i].remaining = 0;
            dsp->rings[i].custom = false;
            dsp->rings[i].custom_pos = 0;
        }
    }
    return old;
}

static void rt_ring_trigger_voice(struct rt_dsp *dsp, int combo, bool bullseye)
{
    static const int pentatonic[13] = {0, 2, 4, 7, 9, 12, 14, 16, 19, 21, 24, 26, 28};
    int idx = combo < 0 ? 0 : (combo > 12 ? 12 : combo);
    struct rt_ring_voice *v = &dsp->rings[dsp->next_ring_voice % RT_RING_VOICES];
    dsp->next_ring_voice = (dsp->next_ring_voice + 1) % RT_RING_VOICES;
    v->bullseye = bullseye;
    v->low = 0.0;
    v->high = 0.0;

    if (dsp->custom_sfx && dsp->custom_sfx_frames > 0) {
        int whoosh_len = RT_AUDIO_RATE * 22 / 100;
        v->total = dsp->custom_sfx_frames > whoosh_len ? dsp->custom_sfx_frames : whoosh_len;
        v->remaining = v->total;
        v->base_hz = 0.0;
        v->custom = true;
        v->custom_pos = 0;
        v->custom_gain = (bullseye ? 0.52 : 0.42) * (1.0 + 0.025 * (double)idx);
        return;
    }

    double base_hz = 329.6275569 * pow(2.0, (double)pentatonic[idx] / 12.0);
    v->total = bullseye ? (RT_AUDIO_RATE * 64 / 100) : (RT_AUDIO_RATE * 44 / 100);
    v->remaining = v->total;
    v->base_hz = base_hz;
    v->custom = false;
    v->custom_pos = 0;
    v->custom_gain = 0.0;
}

static void rt_ring_chime_sample(struct rt_stereo *mix, const struct rt_ring_voice *v, double t)
{
    double f0 = v->base_hz;
    double env1 = rt_ramp(t, 0.005, 0.016) * exp(-7.5 * fmax(0.0, t - 0.005));
    double n1 = (rt_wave(f0 * t) + 0.30 * rt_wave(2.0 * f0 * t)) * env1;

    double t2 = fmax(0.0, t - 0.052);
    double env2 = rt_ramp(t, 0.052, 0.064) * exp(-6.8 * t2);
    double n2 = (rt_wave(f0 * 1.259921 * t2) + 0.26 * rt_wave(f0 * 2.519842 * t2)) * env2;

    double chime_l = 0.16 * (n1 + 0.90 * n2);
    double chime_r = chime_l;
    if (v->bullseye) {
        double t3 = fmax(0.0, t - 0.095);
        double env3 = rt_ramp(t, 0.095, 0.112) * exp(-4.8 * t3);
        double fifth = rt_wave(f0 * 1.498307 * t3);
        double oct = rt_wave(f0 * 2.0 * t3);
        double shim_l = 0.35 * rt_wave((f0 * 2.996614 - 2.5) * t3);
        double shim_r = 0.35 * rt_wave((f0 * 2.996614 + 2.5) * t3);
        chime_l += 0.15 * env3 * (0.70 * fifth + 0.65 * oct + shim_l);
        chime_r += 0.15 * env3 * (0.70 * fifth + 0.65 * oct + shim_r);
    }
    mix->left += chime_l;
    mix->right += chime_r;
}

static void rt_ring_voice_sample(struct rt_stereo *mix, struct rt_ring_voice *v,
                                 const struct rt_dsp *dsp, double n)
{
    if (v->remaining <= 0)
        return;
    double t = (double)(v->total - v->remaining) / (double)RT_AUDIO_RATE;
    double whoosh_tail = 1.0 - rt_ramp(t, 0.032, 0.18);
    double air = rt_lp(&v->high, n, 0.18) - rt_lp(&v->low, n, 0.025);
    double pass = 0.92 * air * whoosh_tail * rt_ramp(t, 0.0, 0.014);
    double sweep = 0.22 * (1.0 - 2.0 * rt_clamp(t / 0.18, 0.0, 1.0));

    mix->left += pass * (1.0 + sweep);
    mix->right += pass * (1.0 - sweep);

    if (v->custom) {
        if (dsp->custom_sfx && v->custom_pos < dsp->custom_sfx_frames) {
            size_t idx = (size_t)v->custom_pos * 2u;
            mix->left += (double)dsp->custom_sfx[idx] * v->custom_gain;
            mix->right += (double)dsp->custom_sfx[idx + 1u] * v->custom_gain;
            ++v->custom_pos;
        }
    } else {
        rt_ring_chime_sample(mix, v, t);
    }
    --v->remaining;
}

static void rt_reload_trigger_voice(struct rt_dsp *dsp, bool ok)
{
    dsp->reload.remaining = RT_RELOAD_SAMPLES;
    dsp->reload.ok = ok;
}

static void rt_reload_sample(struct rt_stereo *mix, struct rt_reload_voice *r)
{
    if (r->remaining <= 0)
        return;
    double t = (double)(RT_RELOAD_SAMPLES - r->remaining) / (double)RT_AUDIO_RATE;
    double env = rt_ramp(t, 0.0, 0.006) * exp(-34.0 * t);
    double sig = 0.0;
    if (r->ok) {
        sig = 0.045 * env * (0.70 * rt_wave(1318.51 * t) + 0.45 * rt_wave(1975.53 * t));
    } else {
        sig = 0.040 * env * (0.75 * rt_wave(329.63 * t) + 0.50 * rt_wave(293.66 * t));
    }
    mix->left += sig;
    mix->right += sig;
    --r->remaining;
}

static double rt_limit_channel(double *dc_state, double raw, double env)
{
    if (!isfinite(raw))
        raw = 0.0;
    double centered = raw - rt_lp(dc_state, raw, 0.0015);
    double limited = rt_peak_limit * tanh(1.45 * centered) * env;
    return rt_clamp(limited, -rt_peak_limit, rt_peak_limit);
}

static struct rt_stereo rt_dsp_step_sample(struct rt_dsp *dsp, const struct rt_block_ctrl *ctrl)
{
    struct rt_stereo engine_bus = {0};
    struct rt_stereo ambient_bus = {0};
    double cockpit = 0.0;
    rt_airframe_sample(dsp, &ctrl->snap, &engine_bus, &ambient_bus, &cockpit);

    double n = rt_noise(dsp);
    rt_rival_sample(&ambient_bus, &dsp->rival, &ctrl->snap, ctrl->rival_doppler, n);
    rt_train_sample(&ambient_bus, &dsp->train, &ctrl->snap, ctrl->train_doppler,
                    dsp->sim_time, n);
    rt_masonry_reverb(&dsp->player, &ambient_bus,
                      (double)ctrl->snap.arch_wet, (double)ctrl->snap.valley_wet);
    rt_canopy_filter(&dsp->player, &ambient_bus, cockpit);

    struct rt_stereo mix = {
        .left = engine_bus.left + ambient_bus.left,
        .right = engine_bus.right + ambient_bus.right,
    };
    for (int i = 0; i < RT_RING_VOICES; ++i)
        rt_ring_voice_sample(&mix, &dsp->rings[i], dsp, n);
    rt_reload_sample(&mix, &dsp->reload);

    double target_env = (ctrl->snap.active && !ctrl->snap.muted) ? 1.0 : 0.0;
    double env = rt_lp(&dsp->master_env, target_env, 0.002);
    dsp->sim_time += 1.0 / (double)RT_AUDIO_RATE;
    return (struct rt_stereo){
        .left = rt_limit_channel(&dsp->dc[0], mix.left, env),
        .right = rt_limit_channel(&dsp->dc[1], mix.right, env),
    };
}

static void rt_dsp_apply_events(struct rt_dsp *dsp, const struct rt_block_ctrl *ctrl)
{
    if (!dsp->seeded && ctrl->snap.active)
        rt_dsp_seed_from_snap(dsp, &ctrl->snap);
    for (int i = 0; i < ctrl->ring_count; ++i)
        rt_ring_trigger_voice(dsp, ctrl->ring_events[i].combo, ctrl->ring_events[i].bullseye);
    if (ctrl->has_reload)
        rt_reload_trigger_voice(dsp, ctrl->reload_ok);
}

static int16_t rt_float_to_s16(double sample)
{
    double clamped = rt_clamp(sample, -1.0, 1.0);
    long v = lround(clamped * 32767.0);
    if (v > 32767)
        return 32767;
    if (v < -32768)
        return -32768;
    return (int16_t)v;
}

static void rt_dsp_render_s16(struct rt_dsp *dsp, const struct rt_block_ctrl *ctrl,
                              int16_t *out_lr, int frames)
{
    rt_dsp_apply_events(dsp, ctrl);
    for (int i = 0; i < frames; ++i) {
        struct rt_stereo s = rt_dsp_step_sample(dsp, ctrl);
        out_lr[2 * i] = rt_float_to_s16(s.left);
        out_lr[2 * i + 1] = rt_float_to_s16(s.right);
    }
}

/* ---------- Shared Lock-Protected Mailbox & Platform Backends ---------- */

#if !defined(_WIN32)
typedef struct rt_snd_pcm rt_snd_pcm_t;
typedef unsigned long rt_pcm_uframes_t;
typedef long rt_pcm_sframes_t;

typedef int (*rt_alsa_open_fn)(rt_snd_pcm_t **, const char *, int, int);
typedef int (*rt_alsa_set_params_fn)(rt_snd_pcm_t *, int, int, unsigned int,
                                     unsigned int, int, unsigned int);
typedef rt_pcm_sframes_t (*rt_alsa_writei_fn)(rt_snd_pcm_t *, const void *, rt_pcm_uframes_t);
typedef int (*rt_alsa_prepare_fn)(rt_snd_pcm_t *);
typedef int (*rt_alsa_drain_fn)(rt_snd_pcm_t *);
typedef int (*rt_alsa_close_fn)(rt_snd_pcm_t *);

struct rt_alsa_api {
    void *lib;
    rt_snd_pcm_t *pcm;
    rt_alsa_open_fn open;
    rt_alsa_set_params_fn set_params;
    rt_alsa_writei_fn writei;
    rt_alsa_prepare_fn prepare;
    rt_alsa_drain_fn drain;
    rt_alsa_close_fn close;
};
#endif

struct rs_rt_audio_impl {
#if defined(_WIN32)
    CRITICAL_SECTION mu;
    HANDLE event;
    HANDLE thread;
    HWAVEOUT wave_out;
    WAVEHDR hdrs[RT_WIN_BUFS];
    int16_t pcm[RT_WIN_BUFS][RT_BUF_FRAMES * RT_AUDIO_CHANNELS];
#else
    pthread_mutex_t mu;
    pthread_t thread;
    struct rt_alsa_api alsa;
#endif
    bool has_device;
    bool thread_started;
    bool stop_requested;
    bool prev_valid;
    float prev_time_sec;
    float prev_rival_dist;
    float prev_train_dist;
    double rival_doppler;
    double train_doppler;
    struct rs_rt_audio_snap snap;
    struct rt_ring_event ring_q[RT_RING_QUEUE_CAP];
    int ring_head;
    int ring_count;
    bool reload_pending;
    bool reload_ok;
    float *pending_sfx;
    int pending_sfx_frames;
    bool sfx_swap_pending;
    float *retired_sfx;
    uint64_t frames_rendered;
    struct rt_dsp dsp;
};

static void rt_lock(struct rs_rt_audio_impl *impl)
{
#if defined(_WIN32)
    EnterCriticalSection(&impl->mu);
#else
    (void)pthread_mutex_lock(&impl->mu);
#endif
}

static void rt_unlock(struct rs_rt_audio_impl *impl)
{
#if defined(_WIN32)
    LeaveCriticalSection(&impl->mu);
#else
    (void)pthread_mutex_unlock(&impl->mu);
#endif
}

static bool rt_is_stopping(struct rs_rt_audio_impl *impl)
{
    rt_lock(impl);
    bool stop = impl->stop_requested;
    rt_unlock(impl);
    return stop;
}

static float *rt_sync_swap_sfx_locked(struct rs_rt_audio_impl *impl)
{
    if (!impl->sfx_swap_pending)
        return NULL;
    float *prev = rt_dsp_swap_ring_sfx(&impl->dsp, impl->pending_sfx, impl->pending_sfx_frames);
    impl->pending_sfx = NULL;
    impl->pending_sfx_frames = 0;
    impl->sfx_swap_pending = false;
    if (prev && !impl->retired_sfx) {
        impl->retired_sfx = prev;
        return NULL;
    }
    return prev;
}

static void rt_sync_pull(struct rs_rt_audio_impl *impl, struct rt_block_ctrl *out)
{
    memset(out, 0, sizeof(*out));
    rt_lock(impl);
    out->snap = impl->snap;
    out->rival_doppler = impl->rival_doppler;
    out->train_doppler = impl->train_doppler;
    while (impl->ring_count > 0 && out->ring_count < RT_RING_QUEUE_CAP) {
        out->ring_events[out->ring_count++] = impl->ring_q[impl->ring_head];
        impl->ring_head = (impl->ring_head + 1) % RT_RING_QUEUE_CAP;
        --impl->ring_count;
    }
    if (impl->reload_pending) {
        out->has_reload = true;
        out->reload_ok = impl->reload_ok;
        impl->reload_pending = false;
    }
    float *overflow_sfx = rt_sync_swap_sfx_locked(impl);
    rt_unlock(impl);
    free(overflow_sfx);
}

static void rt_record_frames(struct rs_rt_audio_impl *impl, uint64_t frames)
{
    rt_lock(impl);
    impl->frames_rendered += frames;
    rt_unlock(impl);
}

static double rt_compute_doppler(double prev_dist, double cur_dist, double dt)
{
    double v_rad = (cur_dist - prev_dist) / dt;
    if (fabs(v_rad) > 200.0)
        return 1.0;
    return rt_clamp(343.0 / (343.0 + v_rad), 0.65, 1.55);
}

static void rt_update_doppler_locked(struct rs_rt_audio_impl *impl,
                                     const struct rs_rt_audio_snap *s)
{
    if (!impl->prev_valid) {
        impl->rival_doppler = 1.0;
        impl->train_doppler = 1.0;
        impl->prev_valid = true;
    } else {
        double dt = (double)s->time_sec - (double)impl->prev_time_sec;
        if (dt > 1.0e-4 && dt < 0.25) {
            impl->rival_doppler = rt_compute_doppler((double)impl->prev_rival_dist,
                                                     (double)s->rival_dist_m, dt);
            impl->train_doppler = rt_compute_doppler((double)impl->prev_train_dist,
                                                     (double)s->train_dist_m, dt);
        } else if (dt >= 0.25 || dt < -1.0e-4) {
            impl->rival_doppler = 1.0;
            impl->train_doppler = 1.0;
        }
    }
    impl->prev_time_sec = s->time_sec;
    impl->prev_rival_dist = s->rival_dist_m;
    impl->prev_train_dist = s->train_dist_m;
}

#if defined(_WIN32)
static void rt_win_submit_buf(struct rs_rt_audio_impl *impl, int idx)
{
    struct rt_block_ctrl ctrl;
    rt_sync_pull(impl, &ctrl);
    rt_dsp_render_s16(&impl->dsp, &ctrl, impl->pcm[idx], RT_BUF_FRAMES);
    rt_record_frames(impl, (uint64_t)RT_BUF_FRAMES);
    (void)waveOutWrite(impl->wave_out, &impl->hdrs[idx], sizeof(WAVEHDR));
}

static DWORD WINAPI rt_win_thread(LPVOID arg)
{
    struct rs_rt_audio_impl *impl = (struct rs_rt_audio_impl *)arg;
    for (int i = 0; i < RT_WIN_BUFS; ++i)
        rt_win_submit_buf(impl, i);

    while (!rt_is_stopping(impl)) {
        for (int i = 0; i < RT_WIN_BUFS; ++i) {
            if ((impl->hdrs[i].dwFlags & WHDR_DONE) != 0u && !rt_is_stopping(impl))
                rt_win_submit_buf(impl, i);
        }
        if (!rt_is_stopping(impl))
            (void)WaitForSingleObject(impl->event, 50u);
    }
    return 0;
}

static void rt_win_close_device(struct rs_rt_audio_impl *impl)
{
    if (!impl->wave_out)
        return;
    (void)waveOutReset(impl->wave_out);
    for (int i = 0; i < RT_WIN_BUFS; ++i) {
        if ((impl->hdrs[i].dwFlags & WHDR_PREPARED) != 0u)
            (void)waveOutUnprepareHeader(impl->wave_out, &impl->hdrs[i], sizeof(WAVEHDR));
    }
    (void)waveOutClose(impl->wave_out);
    impl->wave_out = NULL;
    impl->has_device = false;
}

static bool rt_win_prepare_buffers(struct rs_rt_audio_impl *impl)
{
    for (int i = 0; i < RT_WIN_BUFS; ++i) {
        memset(&impl->hdrs[i], 0, sizeof(WAVEHDR));
        impl->hdrs[i].lpData = (LPSTR)(void *)impl->pcm[i];
        impl->hdrs[i].dwBufferLength = (DWORD)(RT_BUF_FRAMES * RT_AUDIO_CHANNELS * sizeof(int16_t));
        if (waveOutPrepareHeader(impl->wave_out, &impl->hdrs[i], sizeof(WAVEHDR)) != MMSYSERR_NOERROR)
            return false;
    }
    return true;
}

static void rt_platform_open(struct rs_rt_audio_impl *impl)
{
    InitializeCriticalSection(&impl->mu);
    impl->event = CreateEventA(NULL, FALSE, FALSE, NULL);
    if (!impl->event)
        return;

    WAVEFORMATEX wfx = {0};
    wfx.wFormatTag = WAVE_FORMAT_PCM;
    wfx.nChannels = RT_AUDIO_CHANNELS;
    wfx.nSamplesPerSec = RT_AUDIO_RATE;
    wfx.wBitsPerSample = 16;
    wfx.nBlockAlign = (WORD)(wfx.nChannels * (wfx.wBitsPerSample / 8));
    wfx.nAvgBytesPerSec = wfx.nSamplesPerSec * wfx.nBlockAlign;

    MMRESULT mr = waveOutOpen(&impl->wave_out, WAVE_MAPPER, &wfx,
                              (DWORD_PTR)impl->event, 0, CALLBACK_EVENT);
    if (mr != MMSYSERR_NOERROR || !rt_win_prepare_buffers(impl)) {
        rt_win_close_device(impl);
        CloseHandle(impl->event);
        impl->event = NULL;
        return;
    }
    impl->has_device = true;
    impl->thread = CreateThread(NULL, 0, rt_win_thread, impl, 0, NULL);
    if (!impl->thread) {
        rt_win_close_device(impl);
        CloseHandle(impl->event);
        impl->event = NULL;
        return;
    }
    (void)SetThreadPriority(impl->thread, THREAD_PRIORITY_ABOVE_NORMAL);
    impl->thread_started = true;
}

static void rt_platform_close(struct rs_rt_audio_impl *impl)
{
    rt_lock(impl);
    impl->stop_requested = true;
    rt_unlock(impl);
    if (impl->event)
        (void)SetEvent(impl->event);
    if (impl->thread_started && impl->thread) {
        (void)WaitForSingleObject(impl->thread, INFINITE);
        CloseHandle(impl->thread);
        impl->thread = NULL;
        impl->thread_started = false;
    }
    rt_win_close_device(impl);
    if (impl->event) {
        CloseHandle(impl->event);
        impl->event = NULL;
    }
    DeleteCriticalSection(&impl->mu);
}

#else

static bool rt_load_sym(void *lib, const char *name, void *dst, size_t sz)
{
    void *sym = dlsym(lib, name);
    if (!sym || sz != sizeof(sym))
        return false;
    memcpy(dst, &sym, sz);
    return true;
}

static bool rt_alsa_load_api(struct rt_alsa_api *a)
{
    a->lib = dlopen("libasound.so.2", RTLD_LAZY);
    if (!a->lib)
        return false;
    bool ok = rt_load_sym(a->lib, "snd_pcm_open", &a->open, sizeof(a->open)) &&
              rt_load_sym(a->lib, "snd_pcm_set_params", &a->set_params, sizeof(a->set_params)) &&
              rt_load_sym(a->lib, "snd_pcm_writei", &a->writei, sizeof(a->writei)) &&
              rt_load_sym(a->lib, "snd_pcm_prepare", &a->prepare, sizeof(a->prepare)) &&
              rt_load_sym(a->lib, "snd_pcm_drain", &a->drain, sizeof(a->drain)) &&
              rt_load_sym(a->lib, "snd_pcm_close", &a->close, sizeof(a->close));
    if (!ok) {
        (void)dlclose(a->lib);
        a->lib = NULL;
    }
    return ok;
}

static void rt_alsa_cleanup(struct rt_alsa_api *a)
{
    if (a->pcm) {
        (void)a->close(a->pcm);
        a->pcm = NULL;
    }
    if (a->lib) {
        (void)dlclose(a->lib);
        a->lib = NULL;
    }
}

static void *rt_posix_thread(void *arg)
{
    struct rs_rt_audio_impl *impl = (struct rs_rt_audio_impl *)arg;
    int16_t buf[RT_BUF_FRAMES * RT_AUDIO_CHANNELS];
    while (!rt_is_stopping(impl)) {
        struct rt_block_ctrl ctrl;
        rt_sync_pull(impl, &ctrl);
        rt_dsp_render_s16(&impl->dsp, &ctrl, buf, RT_BUF_FRAMES);
        rt_record_frames(impl, (uint64_t)RT_BUF_FRAMES);
        rt_pcm_sframes_t n = impl->alsa.writei(impl->alsa.pcm, buf, (rt_pcm_uframes_t)RT_BUF_FRAMES);
        if (n < 0)
            (void)impl->alsa.prepare(impl->alsa.pcm);
    }
    return NULL;
}

static void rt_platform_open(struct rs_rt_audio_impl *impl)
{
    (void)pthread_mutex_init(&impl->mu, NULL);
    if (!rt_alsa_load_api(&impl->alsa))
        return;
    /* ALSA ABI: playback=0, format S16_LE=2, access RW_INTERLEAVED=3, channels, rate, resample, latency_us. */
    if (impl->alsa.open(&impl->alsa.pcm, "default", 0, 0) < 0 ||
        impl->alsa.set_params(impl->alsa.pcm, 2, 3, RT_AUDIO_CHANNELS, RT_AUDIO_RATE, 1, 80000u) < 0) {
        rt_alsa_cleanup(&impl->alsa);
        return;
    }
    impl->has_device = true;
    if (pthread_create(&impl->thread, NULL, rt_posix_thread, impl) != 0) {
        rt_alsa_cleanup(&impl->alsa);
        impl->has_device = false;
        return;
    }
    impl->thread_started = true;
}

static void rt_platform_close(struct rs_rt_audio_impl *impl)
{
    rt_lock(impl);
    impl->stop_requested = true;
    rt_unlock(impl);
    if (impl->thread_started) {
        (void)pthread_join(impl->thread, NULL);
        impl->thread_started = false;
    }
    if (impl->has_device && impl->alsa.pcm) {
        (void)impl->alsa.drain(impl->alsa.pcm);
        impl->has_device = false;
    }
    rt_alsa_cleanup(&impl->alsa);
    (void)pthread_mutex_destroy(&impl->mu);
}
#endif

/* ---------- Public API ---------- */

bool rs_rt_audio_start(struct rs_rt_audio *a)
{
    if (!a)
        return false;
    if (a->impl)
        return true;

    struct rs_rt_audio_impl *impl = calloc(1, sizeof(*impl));
    if (!impl)
        return false;

    impl->rival_doppler = 1.0;
    impl->train_doppler = 1.0;
    rt_dsp_init(&impl->dsp);
    rt_platform_open(impl);
    a->impl = impl;
    return true;
}

void rs_rt_audio_update(struct rs_rt_audio *a, const struct rs_rt_audio_snap *snap)
{
    if (!a || !a->impl || !snap)
        return;
    struct rs_rt_audio_impl *impl = (struct rs_rt_audio_impl *)a->impl;
    struct rs_rt_audio_snap clean = rt_sanitize_snap(snap);
    rt_lock(impl);
    rt_update_doppler_locked(impl, &clean);
    impl->snap = clean;
    rt_unlock(impl);
}

void rs_rt_audio_trigger_ring(struct rs_rt_audio *a, int combo, bool bullseye)
{
    if (!a || !a->impl)
        return;
    struct rs_rt_audio_impl *impl = (struct rs_rt_audio_impl *)a->impl;
    rt_lock(impl);
    if (impl->ring_count < RT_RING_QUEUE_CAP) {
        int slot = (impl->ring_head + impl->ring_count) % RT_RING_QUEUE_CAP;
        impl->ring_q[slot] = (struct rt_ring_event){.combo = combo, .bullseye = bullseye};
        ++impl->ring_count;
    }
    rt_unlock(impl);
}

void rs_rt_audio_trigger_reload(struct rs_rt_audio *a, bool ok)
{
    if (!a || !a->impl)
        return;
    struct rs_rt_audio_impl *impl = (struct rs_rt_audio_impl *)a->impl;
    rt_lock(impl);
    impl->reload_pending = true;
    impl->reload_ok = ok;
    rt_unlock(impl);
}

static void rt_resample_frame(const float *src, int src_frames, int sample_rate,
                              int out_idx, float *dst)
{
    double pos = (sample_rate == RT_AUDIO_RATE)
                     ? (double)out_idx
                     : ((double)out_idx * (double)sample_rate) / (double)RT_AUDIO_RATE;
    int i0 = (int)pos;
    if (i0 < 0)
        i0 = 0;
    if (i0 >= src_frames)
        i0 = src_frames - 1;
    int i1 = (i0 + 1 < src_frames) ? (i0 + 1) : i0;
    double frac = rt_clamp(pos - (double)i0, 0.0, 1.0);
    size_t s0 = (size_t)i0 * 2u;
    size_t s1 = (size_t)i1 * 2u;
    dst[0] = (float)rt_lerp(rt_clean_sample(src[s0]), rt_clean_sample(src[s1]), frac);
    dst[1] = (float)rt_lerp(rt_clean_sample(src[s0 + 1u]), rt_clean_sample(src[s1 + 1u]), frac);
}

static float *rt_resample_sfx(const float *interleaved_lr, int frames,
                              int sample_rate, int *out_frames_ptr)
{
    double scaled = ((double)frames * (double)RT_AUDIO_RATE) / (double)sample_rate;
    int out_frames = (int)llround(rt_clamp(scaled, 1.0, (double)RT_CUSTOM_SFX_MAX_FRAMES));
    if (out_frames < 1)
        out_frames = 1;
    if (out_frames > RT_CUSTOM_SFX_MAX_FRAMES)
        out_frames = RT_CUSTOM_SFX_MAX_FRAMES;

    float *buf = malloc((size_t)out_frames * RT_AUDIO_CHANNELS * sizeof(float));
    if (!buf)
        return NULL;

    for (int i = 0; i < out_frames; ++i)
        rt_resample_frame(interleaved_lr, frames, sample_rate, i, &buf[(size_t)i * 2u]);
    *out_frames_ptr = out_frames;
    return buf;
}

static void rt_install_sfx(struct rs_rt_audio_impl *impl, float *buf, int frames)
{
    float *old_pending = NULL;
    float *old_retired = NULL;
    float *old_active = NULL;

    rt_lock(impl);
    old_pending = impl->pending_sfx;
    old_retired = impl->retired_sfx;
    impl->retired_sfx = NULL;
    if (!impl->thread_started) {
        impl->pending_sfx = NULL;
        impl->pending_sfx_frames = 0;
        impl->sfx_swap_pending = false;
        old_active = rt_dsp_swap_ring_sfx(&impl->dsp, buf, frames);
    } else {
        impl->pending_sfx = buf;
        impl->pending_sfx_frames = frames;
        impl->sfx_swap_pending = true;
    }
    rt_unlock(impl);

    free(old_pending);
    free(old_retired);
    free(old_active);
}

bool rs_rt_audio_set_ring_sfx(struct rs_rt_audio *a, const float *interleaved_lr,
                              int frames, int sample_rate)
{
    if (!a || !a->impl || frames < 0)
        return false;
    struct rs_rt_audio_impl *impl = (struct rs_rt_audio_impl *)a->impl;
    if (frames == 0) {
        rt_install_sfx(impl, NULL, 0);
        return true;
    }
    if (!interleaved_lr || sample_rate < RT_SFX_MIN_RATE || sample_rate > RT_SFX_MAX_RATE)
        return false;

    int out_frames = 0;
    float *buf = rt_resample_sfx(interleaved_lr, frames, sample_rate, &out_frames);
    if (!buf)
        return false;
    rt_install_sfx(impl, buf, out_frames);
    return true;
}

uint64_t rs_rt_audio_frames_rendered(const struct rs_rt_audio *a)
{
    if (!a || !a->impl)
        return 0;
    struct rs_rt_audio_impl *impl = (struct rs_rt_audio_impl *)a->impl;
    rt_lock(impl);
    uint64_t total = impl->frames_rendered;
    rt_unlock(impl);
    return total;
}

void rs_rt_audio_stop(struct rs_rt_audio *a)
{
    if (!a || !a->impl)
        return;
    struct rs_rt_audio_impl *impl = (struct rs_rt_audio_impl *)a->impl;
    rt_platform_close(impl);
    free(impl->pending_sfx);
    free(impl->retired_sfx);
    free(impl->dsp.custom_sfx);
    free(impl);
    a->impl = NULL;
}

void rs_rt_audio_render_test_pcm(const struct rs_rt_audio_snap *snap,
                                 bool trigger_ring, int combo, bool bullseye,
                                 float *interleaved_lr, int frames)
{
    if (!interleaved_lr || frames <= 0)
        return;
    struct rt_dsp *dsp = calloc(1, sizeof(*dsp));
    if (!dsp) {
        memset(interleaved_lr, 0, (size_t)frames * RT_AUDIO_CHANNELS * sizeof(float));
        return;
    }
    rt_dsp_init(dsp);

    struct rt_block_ctrl ctrl = {0};
    ctrl.snap = rt_sanitize_snap(snap);
    ctrl.rival_doppler = 1.0;
    ctrl.train_doppler = 1.0;
    rt_dsp_seed_from_snap(dsp, &ctrl.snap);
    if (trigger_ring)
        rt_ring_trigger_voice(dsp, combo, bullseye);

    for (int i = 0; i < frames; ++i) {
        struct rt_stereo s = rt_dsp_step_sample(dsp, &ctrl);
        interleaved_lr[2 * i] = (float)s.left;
        interleaved_lr[2 * i + 1] = (float)s.right;
    }
    free(dsp);
}

static void rt_position_source(struct rs_vec3 point, struct rs_vec3 ear,
                               struct rs_vec3 right, double reach, double level,
                               float *dist_out, float *pan_out, float *gain_out)
{
    struct rs_vec3 off = rs_v3_sub(point, ear);
    double dist = (double)rs_v3_len(off);
    double range = dist / reach;
    *dist_out = (float)dist;
    *pan_out = (float)rt_clamp((double)rs_v3_dot(right, off) / (dist + 3.0), -0.94, 0.94);
    *gain_out = (float)rt_clamp(level / (1.0 + range * range), 0.0, 1.0);
}

void rs_rt_audio_snap_from_session(struct rs_rt_audio_snap *out,
                                   const struct rs_session *s,
                                   struct rs_vec3 ear,
                                   struct rs_vec3 right,
                                   bool cockpit)
{
    if (!out)
        return;
    memset(out, 0, sizeof(*out));
    if (!s)
        return;

    struct rs_vec3 r = rs_v3_norm(right);
    if (rs_v3_dot(r, r) < 0.25f)
        r = rs_v3(1.0f, 0.0f, 0.0f);

    float t = (float)s->tick / (float)RS_SIM_HZ;
    struct rs_vec3 pilot = s->pilot.pos;
    float terrain_y = rs_sim_terrain_height(pilot.x, pilot.z);
    float agl = fmaxf(0.0f, pilot.y - terrain_y);

    out->time_sec = t;
    out->speed_mps = (float)rt_clamp((double)s->pilot.speed, 0.0, 150.0);
    out->throttle = (float)rt_clamp((double)s->cmd_power, 0.0, 1.0);
    out->altitude_m = (float)rt_clamp((double)pilot.y, 0.0, 8000.0);
    out->dive = (float)rt_clamp(-(double)s->pilot.flight, 0.0, 1.0);
    out->boost = s->boosting ? 1.0f : 0.0f;
    out->cockpit = (cockpit || s->cam_mode == RS_CAM_COCKPIT) ? 1.0f : 0.0f;

    /* Viaduct arch proximity across all 48 m masonry bays. */
    struct rs_vec3 voff = rs_v3_sub(pilot, s->viaduct.o);
    double along = fabs((double)rs_v3_dot(voff, s->viaduct.z));
    double span = fabs((double)rs_v3_dot(voff, s->viaduct.x));
    double bay = fabs(remainder(span, 48.0));
    double arch = (1.0 - rt_ramp(along, 4.0, 26.0)) *
                  (1.0 - rt_ramp(bay, 8.0, 18.0)) *
                  (1.0 - rt_ramp(span, 260.0, 315.0)) *
                  rt_pulse((double)pilot.y, 1.0, 5.0, 22.0, 29.0);
    out->arch_wet = (float)rt_clamp(arch, 0.0, 1.0);

    /* Low-altitude valley & river surface reflections. */
    double agl_fac = 1.0 - rt_ramp((double)agl, 8.0, 52.0);
    double shore = (double)rs_sim_shore_dist(pilot.x, pilot.z);
    double water_fac = 1.0 - rt_ramp(shore, 0.0, 65.0);
    out->valley_wet = (float)rt_clamp(agl_fac * (0.45 + 0.55 * water_fac), 0.0, 1.0);

    /* Spatialized rival aircraft & periodic viaduct steam locomotive. */
    struct rs_vec3 rival = rs_sim_rival_pos(s, t);
    rt_position_source(rival, ear, r, 32.0, 0.65,
                       &out->rival_dist_m, &out->rival_pan, &out->rival_gain);

    double cyc = fmod((double)t - 15.9 + 18.75, 37.5);
    if (cyc < 0.0)
        cyc += 37.5;
    double train_dx = 8.0 + (cyc - 18.75) * 16.0;
    double bridge_env = 1.0 - rt_ramp(fabs(train_dx), 255.0, 295.0);
    struct rs_vec3 train = rs_basis_local(s->viaduct, (float)train_dx, 39.3f, 0.0f);
    rt_position_source(train, ear, r, 78.0, 0.85 * bridge_env,
                       &out->train_dist_m, &out->train_pan, &out->train_gain);

    out->active = !s->menu_open;
    out->muted = false;
}
