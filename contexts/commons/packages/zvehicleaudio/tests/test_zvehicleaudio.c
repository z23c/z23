/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zvehicleaudio/zvehicleaudio.h"
#include "zchassis/zchassis.h"
#undef NDEBUG
#include <assert.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>
static double goertzel_at_rate(const float *pcm, size_t frames, double freq, double rate);
static double goertzel(const float *pcm, size_t frames, double freq)
{
    return goertzel_at_rate(pcm, frames, freq, 48000);
}
static zva_drive drive(void)
{
    zva_drive d;
    memset(&d, 0, sizeof d);
    d.sample_rate = 48000;
    d.rpm = 1800;
    d.throttle = 0.45;
    d.engine_load = 0.40;
    d.cylinders = 4;
    d.gear = 2;
    d.gear_ratio = 2.55;
    d.speed_mps = 12;
    d.surface = ZVA_ASPHALT;
    d.place = ZVA_CABIN_INTERIOR;
    d.vehicle_pos.x = 1;
    d.ear.forward.z = 1;
    d.ear.up.y = 1;
    return d;
}
static int bounded(const float *pcm, size_t frames)
{
    size_t i;
    for (i = 0; i < frames * 2; ++i) {
        if (!isfinite((double)pcm[i])) return 0;
        if (pcm[i] < -1.f || pcm[i] > 1.f) return 0;
    }
    return 1;
}
static int play(zva_synth *synth, const zva_drive *d, float *pcm, size_t n, zva_meters *m)
{
    if (zvehicleaudio_init(synth, d->sample_rate) != ZCONTRACT_OK) return 0;
    if (zvehicleaudio_render(synth, d, pcm, n, m) != ZCONTRACT_OK) return 0;
    if (!bounded(pcm, n)) return 0;
    if (!isfinite((double)m->engine_rms) || !isfinite((double)m->tire_rms)) return 0;
    if (!isfinite((double)m->wind_rms) || !isfinite((double)m->transmission_rms)) return 0;
    if (!isfinite((double)m->master_peak) || !isfinite((double)m->doppler_ratio)) return 0;
    if (m->master_peak > 1.f) return 0;
    return 1;
}
static int accel(void)
{
    static zva_synth synth;
    static float pcm[4096];
    zva_drive d = drive();
    zva_meters lo, hi;
    d.rpm = 850;
    d.throttle = 0.05;
    d.engine_load = 0.08;
    d.speed_mps = 0;
    d.gear = 1;
    d.gear_ratio = 3.95;
    if (!play(&synth, &d, pcm, 1024, &lo)) return 1;
    d.rpm = 6200;
    d.throttle = 1;
    d.engine_load = 0.95;
    d.speed_mps = 38;
    d.gear = 3;
    d.gear_ratio = 1.61;
    if (!play(&synth, &d, pcm, 1024, &hi)) return 1;
    return hi.engine_rms > lo.engine_rms * 2.5f ? 0 : 1;
}
static int tone_block(double rpm, float *pcm)
{
    static zva_synth synth;
    zva_drive d = drive();
    zva_meters m;
    d.rpm = rpm;
    d.throttle = 0.7;
    d.engine_load = 0.6;
    d.speed_mps = 8;
    if (!play(&synth, &d, pcm, 1024, &m)) return 0;
    return zvehicleaudio_render(&synth, &d, pcm + 2048, 1024, &m) == ZCONTRACT_OK;
}
static int pitch(void)
{
    static float slow[8192], fast[8192];
    double low_fire, low_harm, high_fire, high_crank;
    if (!tone_block(2000, slow) || !tone_block(4000, fast)) return 1;
    low_fire = goertzel(slow, 2048, 2000.0 / 30.0);
    low_harm = goertzel(slow, 2048, 2000.0 / 15.0);
    high_fire = goertzel(fast, 2048, 4000.0 / 30.0);
    high_crank = goertzel(fast, 2048, 4000.0 / 60.0);
    if (!(low_fire > low_harm * 4.0)) return 1;
    if (!(high_fire > high_crank * 2.0)) return 1;
    return high_fire > low_harm * 8.0 ? 0 : 1;
}
static double max_step(const float *pcm, size_t frames)
{
    double step = 0;
    size_t i;
    for (i = 1; i < frames; ++i) {
        double delta = (double)pcm[2 * i] - (double)pcm[2 * (i - 1)];
        if (delta < 0) delta = -delta;
        if (delta > step) step = delta;
    }
    return step;
}
static int sweep(void)
{
    static zva_synth synth;
    static float pcm[8192];
    static const double rpm[8] = {850, 1800, 2800, 3600, 4300, 5100, 5800, 6200};
    static const int gear[8] = {1, 1, 1, 2, 2, 2, 3, 3};
    static const double speed[8] = {0, 4, 9, 14, 20, 27, 33, 38};
    static const double ratio[8] = {3.95, 3.95, 3.95, 2.55, 2.55, 2.55, 1.61, 1.61};
    zva_meters m;
    int i;
    if (zvehicleaudio_init(&synth, 48000) != ZCONTRACT_OK) return 1;
    for (i = 0; i < 8; ++i) {
        zva_drive d = drive();
        d.rpm = rpm[i];
        d.gear = gear[i];
        d.gear_ratio = ratio[i];
        d.speed_mps = speed[i];
        d.throttle = 0.2 + 0.1 * (double)i;
        d.engine_load = d.throttle;
        if (zvehicleaudio_render(&synth, &d, pcm + (size_t)i * 1024, 512, &m) != ZCONTRACT_OK)
            return 1;
    }
    if (!bounded(pcm, 4096)) return 1;
    return max_step(pcm, 4096) < 0.35 ? 0 : 1;
}
static float wind_at(double speed)
{
    static zva_synth synth;
    static float pcm[4096];
    zva_drive d = drive();
    zva_meters m;
    d.place = ZVA_EXTERIOR_PASSBY;
    d.rpm = 900;
    d.throttle = 0;
    d.engine_load = 0.1;
    d.speed_mps = speed;
    d.gear = 3;
    d.gear_ratio = 1.61;
    d.vehicle_vel.x = speed;
    if (!play(&synth, &d, pcm, 1024, &m)) return -1;
    return m.wind_rms;
}
static int wind(void)
{
    float a = wind_at(0), b = wind_at(10), c = wind_at(20), d = wind_at(30), e = wind_at(40);
    if (a < 0 || b < 0) return 1;
    if (!(a < 1e-5f && b < 1e-5f)) return 1;
    if (!(c > b && d > c && e > d)) return 1;
    return (d / c > 2.0f && d / c < 2.5f) ? 0 : 1;
}
static double goertzel_at_rate(const float *pcm, size_t frames, double freq, double rate)
{
    double w = 2 * 3.141592653589793 * freq / rate;
    double coeff = 2 * cos(w);
    double s1 = 0, s2 = 0;
    size_t i;
    for (i = 0; i < frames; ++i) {
        double s0 = (double)pcm[2 * i] + coeff * s1 - s2;
        s2 = s1;
        s1 = s0;
    }
    return s1 * s1 + s2 * s2 - coeff * s1 * s2;
}
static int slip_render(zva_surface surface, double kappa, double alpha, zva_meters *m, float *pcm)
{
    static zva_synth synth;
    zva_drive d = drive();
    int i;
    d.place = ZVA_EXTERIOR_PASSBY;
    d.surface = surface;
    /* Keep the measured left channel centered, with direct tire sound. */
    d.vehicle_pos.x = 0;
    d.speed_mps = 16;
    d.rpm = 0;
    d.gear = 0;
    for (i = 0; i < ZVA_WHEELS; ++i) {
        d.wheel[i].kappa = kappa;
        d.wheel[i].alpha_rad = alpha;
    }
    return play(&synth, &d, pcm, 1024, m) ? 0 : 1;
}
static int slip(void)
{
    static float asphalt[4096], gravel[4096], roll[4096];
    zva_meters hard_a, hard_g, base;
    double tone_a, tone_g, wide_a = 0, wide_g = 0;
    size_t i;
    if (slip_render(ZVA_ASPHALT, 0.02, 0.02, &base, roll)) return 1;
    /* Above the onset of squeal, where gravel still emphasizes crunch. */
    if (slip_render(ZVA_ASPHALT, 0.16, 0.06, &hard_a, asphalt)) return 1;
    if (slip_render(ZVA_GRAVEL, 0.16, 0.06, &hard_g, gravel)) return 1;
    assert(hard_a.tire_rms > base.tire_rms * 2.f);
    assert(hard_g.tire_rms > base.tire_rms * 2.f);
    tone_a = goertzel(asphalt, 1024, 1680);
    tone_g = goertzel(gravel, 1024, 1680);
    for (i = 0; i < 2048; ++i) {
        wide_a += (double)asphalt[i] * (double)asphalt[i];
        wide_g += (double)gravel[i] * (double)gravel[i];
    }
    assert(tone_a > tone_g * 2.5);
    assert(tone_a / wide_a > tone_g / wide_g * 2.0);
    return 0;
}
static int passby(void)
{
    static zva_synth synth;
    static float pcm[4096];
    zva_drive d = drive();
    zva_meters near, far;
    d.place = ZVA_EXTERIOR_PASSBY;
    d.speed_mps = 30;
    d.vehicle_vel.x = 30;
    d.rpm = 4000;
    d.throttle = 0.8;
    d.gear = 3;
    d.gear_ratio = 1.61;
    d.vehicle_pos.x = -12;
    if (!play(&synth, &d, pcm, 512, &near)) return 1;
    d.vehicle_pos.x = 12;
    if (zvehicleaudio_render(&synth, &d, pcm, 512, &far) != ZCONTRACT_OK) return 1;
    if (!(near.doppler_ratio > 1.02f)) return 1;
    return far.doppler_ratio < 0.98f ? 0 : 1;
}
static double hf_of(zva_place place)
{
    static zva_synth synth;
    static float pcm[4096];
    zva_drive d = drive();
    zva_meters m;
    double e = 0;
    size_t i;
    int w;
    d.place = place;
    d.speed_mps = 36;
    d.rpm = 4500;
    d.throttle = 0.8;
    d.engine_load = 0.7;
    d.vehicle_vel.x = 0;
    for (w = 0; w < ZVA_WHEELS; ++w) {
        d.wheel[w].kappa = 0.48;
        d.wheel[w].alpha_rad = 0.36;
    }
    if (!play(&synth, &d, pcm, 1024, &m)) return -1;
    for (i = 1; i < 1024; ++i) {
        double delta = (double)pcm[2 * i] - (double)pcm[2 * (i - 1)];
        e += delta * delta;
    }
    return e;
}
static int cabin(void)
{
    double inside = hf_of(ZVA_CABIN_INTERIOR);
    double outside = hf_of(ZVA_EXTERIOR_PASSBY);
    if (inside < 0 || outside < 0) return 1;
    return inside < outside * 0.55 ? 0 : 1;
}
#include "zva_fail_closed.h"
#include "zva_hardening.h"

static uint64_t mix_digest(void)
{
    static zva_synth synth;
    static float pcm[2 * ZVA_MAX_FRAMES];
    zva_drive d = drive();
    zva_meters m;
    struct zcontract_digest digest;
    d.rpm = 4100;
    d.throttle = 0.82;
    d.engine_load = 0.7;
    d.speed_mps = 27;
    d.gear = 3;
    d.gear_ratio = 1.61;
    d.wheel[0].kappa = 0.2;
    d.wheel[1].alpha_rad = 0.15;
    zcontract_digest_init(&digest);
    /* Run beyond the first crank revolution so the pin covers the half-order phase. */
    if (!play(&synth, &d, pcm, ZVA_MAX_FRAMES, &m)) return 0;
    zcontract_digest_update(&digest, pcm, sizeof pcm);
    zcontract_digest_update(&digest, &m, sizeof m);
    return zcontract_digest_finish(&digest);
}
int main(void)
{
    assert(accel() == 0);
    assert(pitch() == 0);
    assert(sweep() == 0);
    assert(wind() == 0);
    assert(slip() == 0);
    assert(passby() == 0);
    assert(cabin() == 0);
    fail_closed();
    check_hardening();
    uint64_t digest = mix_digest();
    if (digest != UINT64_C(0x0d6bed9283fe307d)) {
        fprintf(stderr, "zvehicleaudio golden digest mismatch (%016" PRIx64 ")\n", digest);
        return 2;
    }
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
