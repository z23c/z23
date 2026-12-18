/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#undef NDEBUG
#include <assert.h>
#include "zspataudio/zspataudio.h"
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

static zspa_scene scene_of(double rate, double head)
{
    zspa_scene s;
    memset(&s, 0, sizeof s);
    s.rate = rate;
    s.sound_mps = 343;
    s.head_m = head;
    s.ear.forward.z = 1;
    s.ear.up.y = 1;
    return s;
}

static zspa_spread inverse_spread(void)
{
    zspa_spread s;
    memset(&s, 0, sizeof s);
    s.model = ZSPA_INVERSE;
    s.ref_m = 1;
    s.max_m = 100;
    s.rolloff = 1;
    return s;
}

static zspa_source source_at(zspa_v3 pos, double gain)
{
    zspa_source s;
    memset(&s, 0, sizeof s);
    s.active = 1;
    s.pos = pos;
    s.gain = gain;
    s.bandwidth_hz = 1000;
    s.spread = inverse_spread();
    return s;
}

static void test_inverse(void)
{
    zspa_spread sp = inverse_spread();
    zspa_loud near;
    zspa_loud far;
    zspa_loud side;
    zspa_v3 origin = {0, 0, 0};
    double scaled;
    int shown;
    assert(zspa_level(&sp, (zspa_v3){1, 0, 0}, origin, &near));
    assert(zspa_level(&sp, (zspa_v3){2, 0, 0}, origin, &far));
    assert(near.gain == 1.0);
    assert(far.gain == 0.5);
    assert(far.gain == near.gain * 0.5);
    assert(far.db < -6.01 && far.db > -6.03);
    scaled = -far.db * 100.0;
    shown = (int)(scaled + 0.5);
    assert(shown == 602);
    sp.air_hz = 5000;
    sp.air_per_m = 1;
    assert(zspa_level(&sp, (zspa_v3){1, 0, 0}, origin, &near));
    assert(zspa_level(&sp, (zspa_v3){4, 0, 0}, origin, &far));
    assert(far.air_hz < near.air_hz);
    sp = inverse_spread();
    sp.model = ZSPA_LINEAR;
    sp.max_m = 5;
    assert(zspa_level(&sp, (zspa_v3){3, 0, 0}, origin, &side));
    assert(side.gain == 0.5);
    sp.model = ZSPA_EXPONENTIAL;
    sp.rolloff = 1;
    sp.max_m = 100;
    assert(zspa_level(&sp, (zspa_v3){1, 0, 0}, origin, &near));
    assert(zspa_level(&sp, (zspa_v3){2, 0, 0}, origin, &far));
    assert(near.gain == 1.0);
    assert(far.gain < 0.4 && far.gain > 0.3);
    sp = inverse_spread();
    sp.cone = 1;
    sp.aim = (zspa_v3){1, 0, 0};
    sp.inner_rad = 0.2;
    sp.outer_rad = 0.5;
    sp.outer_gain = 0.25;
    assert(zspa_level(&sp, origin, (zspa_v3){1, 0, 0}, &near));
    assert(zspa_level(&sp, origin, (zspa_v3){0, 1, 0}, &far));
    assert(near.cone == 1.0);
    assert(far.cone == 0.25);
}

static void ears_of(const float *out, size_t n, double *eL, double *eR, double *tL, double *tR)
{
    size_t i;
    *eL = 0;
    *eR = 0;
    *tL = 0;
    *tR = 0;
    for (i = 0; i < n; ++i) {
        double l = (double)out[i * 2];
        double r = (double)out[i * 2 + 1];
        *eL += l * l;
        *eR += r * r;
        *tL += (double)i * l * l;
        *tR += (double)i * r * r;
    }
}

static void test_ears(void)
{
    enum { N = 64 };
    zspa_scene sc = scene_of(48000, 0.0875);
    zspa_source right = source_at((zspa_v3){1, 0, 0}, 1);
    zspa_source center = source_at((zspa_v3){0, 0, 1}, 1);
    zspa_voice voice;
    zspa_ears pan;
    float mono[N];
    float out[N * 2];
    double eL, eR, tL, tR;
    size_t i;
    uint64_t d0 = 0;
    uint64_t d1 = 0;
    memset(mono, 0, sizeof mono);
    mono[0] = 1.f;
    memset(&voice, 0, sizeof voice);
    assert(zspa_pan(&sc, right.pos, &pan));
    assert(pan.right_gain > pan.left_gain);
    assert(pan.right_delay < pan.left_delay);
    assert(zspa_mix(&sc, &right, &voice, 1, mono, N, out, N, &d0));
    ears_of(out, N, &eL, &eR, &tL, &tR);
    assert(eR > eL);
    assert(tR / eR < tL / eL);
    memset(&voice, 0, sizeof voice);
    assert(zspa_mix(&sc, &right, &voice, 1, mono, N, out, N, &d1));
    assert(d0 == d1);
    assert(zspa_pan(&sc, center.pos, &pan));
    assert(pan.left_gain == pan.right_gain);
    assert(pan.left_delay == 0 && pan.right_delay == 0);
    for (i = 0; i < N; ++i) mono[i] = (float)((i % 8 + 1) * 0.0625);
    memset(&voice, 0, sizeof voice);
    assert(zspa_mix(&sc, &center, &voice, 1, mono, N, out, N, &d1));
    for (i = 0; i < N; ++i) {
        double l = (double)out[i * 2];
        double r = (double)out[i * 2 + 1];
        assert(l - r < 1e-12 && r - l < 1e-12);
        assert(l != 0.0 || i == 0);
    }
}

static void test_diagonal(void)
{
    zspa_scene sc = scene_of(96000, 0.0875);
    zspa_ears pan;
    double angle = 0x1.921fb54442d18p-1;
    double delay = sc.rate * sc.head_m / sc.sound_mps * (angle + sqrt(0.5));
    assert(zspa_pan(&sc, (zspa_v3){1, 0, 1}, &pan));
    assert(fabs(pan.azimuth - angle) < 1e-15);
    assert(fabs(pan.left_gain - sqrt(0.375) * 0.9375) < 1e-14);
    assert(fabs(pan.right_gain - sqrt(0.625)) < 1e-14);
    assert(fabs(pan.left_delay - delay) < 1e-12 && pan.right_delay == 0);
}

static void test_rate(double rate)
{
    enum { N = 256 };
    zspa_scene sc = scene_of(rate, 0.0875);
    zspa_source src = source_at((zspa_v3){1, 0, -1}, 1);
    zspa_voice voice = {0};
    float mono[N] = {1};
    float out[2 * N];
    double coeff;
    double eL, eR, tL, tR;
    sc.blend = 1;
    sc.occ_hz = rate;
    src.spread.air_hz = rate;
    assert(zspa_lowpass_coeff(0.45 * rate, rate, &coeff));
    assert(zspa_mix(&sc, &src, &voice, 1, mono, N, out, N, NULL));
    assert(fabs(voice.right[0] - coeff * coeff * sqrt(0.875 / 2)) < 1e-14);
    ears_of(out, N, &eL, &eR, &tL, &tR);
    assert(eR > eL && eL > 0);
    assert(tL / eL - tR / eR > 63);
}

static void test_distant(void)
{
    zspa_scene sc = scene_of(96000, 0.0875);
    zspa_source src = source_at((zspa_v3){1e160, 2e160, 2e160}, 1);
    zspa_voice voice = {0};
    zspa_loud level;
    float mono[1] = {1};
    float out[2];
    src.spread.max_m = 1e170;
    assert(zspa_level(&src.spread, src.pos, sc.ear.pos, &level));
    assert(fabs(level.distance_m / 3e160 - 1) < 1e-14);
    assert(level.gain > 0 && level.gain < 1e-160);
    /* Keep the far clamp audible in float while exercising the same geometry. */
    src.spread.max_m = 1e25;
    assert(zspa_mix(&sc, &src, &voice, 1, mono, 1, out, 1, NULL));
    assert(out[0] == 0 && out[1] > 0 && out[1] < 1e-25f);
}

static void test_rejected_block(void)
{
    zspa_scene sc = scene_of(96000, 0.0875);
    zspa_source src[2];
    zspa_voice voices[2] = {0};
    float mono[8] = {1};
    float out[4] = {2, 3, 4, 5};
    uint64_t digest = 17;
    src[0] = src[1] = source_at((zspa_v3){0, 0, 1}, 1);
    assert(!zspa_mix(&sc, NULL, voices, 2, mono, 4, out, 2, &digest));
    mono[5] = NAN;
    assert(!zspa_mix(&sc, src, voices, 2, mono, 4, out, 2, &digest));
    mono[5] = 0;
    src[1].bandwidth_hz = sc.rate / 2;
    assert(!zspa_mix(&sc, src, voices, 2, mono, 4, out, 2, &digest));
    src[1].bandwidth_hz = 1000;
    assert(!zspa_mix(&sc, src, voices, 2, mono, 4, mono + 3, 2, &digest));
    src[1].gain = DBL_MAX;
    mono[5] = 2;
    assert(!zspa_mix(&sc, src, voices, 2, mono, 4, out, 2, &digest));
    assert(!zspa_mix(&sc, src, voices, 2, mono, 4, out, 2, NULL));
    src[1].gain = 1;
    voices[1].left[0] = NAN;
    assert(!zspa_mix(&sc, src, voices, 2, mono, 4, out, 2, &digest));
    assert(voices[0].head == 0 && voices[1].head == 0 && digest == 17);
    assert(memcmp(out, (float[]){2, 3, 4, 5}, sizeof out) == 0);
}

static double addd(double a, double b)
{
    volatile double r = a + b;
    return r;
}

static double det_sin(double x)
{
    const double pi = 0x1.921fb54442d18p+1;
    const double h = 0x1.921fb54442d18p+0;
    volatile double z, z2, t, s;
    int neg = 0;
    if (x < 0) { neg = 1; x = -x; }
    if (x > pi) x = addd(x, -pi);
    if (x > h) x = addd(pi, -x);
    z = x; z2 = z * z; t = z; s = z;
    t = t * z2; t = t / -6.0; s = s + t;
    t = t * z2; t = t / -20.0; s = s + t;
    t = t * z2; t = t / -42.0; s = s + t;
    return neg ? -s : s;
}

static void fill_sine(float *dst, size_t n, double freq, double rate)
{
    const double twopi = 0x1.921fb54442d18p+2;
    double phase = 0, step = addd(twopi * freq / rate, 0);
    size_t i;
    for (i = 0; i < n; ++i) {
        dst[i] = (float)(0.05 * det_sin(phase));
        phase = addd(phase, step);
        if (phase > twopi) phase = addd(phase, -twopi);
    }
}

static double band_energy(const float *stereo, size_t n)
{
    double e = 0;
    size_t i;
    for (i = n / 2; i < n; ++i) e = addd(e, (double)stereo[i * 2] * stereo[i * 2]);
    return e;
}

static void test_occlusion(void)
{
    enum { N = 1024 };
    zspa_scene sc = scene_of(48000, 0.0875);
    zspa_source src = source_at((zspa_v3){0, 0, 1}, 1);
    zspa_voice voice;
    float mono[N];
    float out[N * 2];
    double low, high;
    sc.blend = 1;
    sc.occ_hz = 400;
    fill_sine(mono, N, 200, sc.rate);
    memset(&voice, 0, sizeof voice);
    assert(zspa_mix(&sc, &src, &voice, 1, mono, N, out, N, NULL));
    low = band_energy(out, N);
    fill_sine(mono, N, 6000, sc.rate);
    memset(&voice, 0, sizeof voice);
    assert(zspa_mix(&sc, &src, &voice, 1, mono, N, out, N, NULL));
    high = band_energy(out, N);
    assert(high > 0);
    assert(high < low);
}

static void test_bound(void)
{
    enum { N = 64, S = 4 };
    zspa_scene sc = scene_of(48000, 0.0875);
    zspa_source src[S];
    zspa_voice voice[S];
    float mono[S * N];
    float out[N * 2];
    double lim = 0;
    size_t i;
    uint64_t digest = 0;
    memset(mono, 0, sizeof mono);
    memset(voice, 0, sizeof voice);
    for (i = 0; i < S * N; ++i) mono[i] = 1.f;
    for (i = 0; i < S; ++i) src[i] = source_at((zspa_v3){0, 0, 1}, 8);
    assert(zspa_limit(4, &lim));
    assert(lim < 1 && lim > 0.5);
    assert(zspa_mix(&sc, src, voice, S, mono, N, out, N, &digest));
    for (i = 0; i < N * 2; ++i) {
        assert(out[i] <= 1.f && out[i] >= -1.f);
    }
    assert(out[0] > 0.5f);
    assert(digest != 0);
}

static void test_doppler(void)
{
    zspa_scene sc = scene_of(48000, 0.0875);
    zspa_source src = source_at((zspa_v3){0, 0, -8}, 1);
    double toward = 0;
    double away = 0;
    double fast = 0;
    src.vel = (zspa_v3){0, 0, 10};
    assert(zspa_doppler(&sc, &src, &toward));
    assert(toward > 1);
    src.vel = (zspa_v3){0, 0, -10};
    assert(zspa_doppler(&sc, &src, &away));
    assert(away < 1);
    src.vel = (zspa_v3){0, 0, 100000};
    assert(zspa_doppler(&sc, &src, &fast));
    assert(fast > 1 && fast < 200);
    assert(fast == fast && fast < 1e300 && fast > -1e300);
    src.vel = (zspa_v3){0, 0, 0};
    sc.ear.vel = (zspa_v3){0, 0, -10};
    assert(zspa_doppler(&sc, &src, &toward));
    assert(toward > 1);
}

static void test_guards(void)
{
    enum { N = 32 };
    zspa_scene sc = scene_of(48000, 0.0875);
    zspa_source src = source_at((zspa_v3){1, 0, 0}, 1);
    zspa_voice voice;
    zspa_ears pan;
    float mono[N];
    float out[N * 2];
    double ratio = 0;
    double coeff = 0;
    uint64_t digest = 1;
    memset(&voice, 0, sizeof voice);
    memset(mono, 0, sizeof mono);
    memset(out, 0, sizeof out);
    out[0] = 2.f;
    assert(!zspa_doppler(NULL, &src, &ratio));
    assert(!zspa_pan(NULL, src.pos, &pan));
    assert(!zspa_mix(NULL, &src, &voice, 1, mono, N, out, N, &digest));
    assert(!zspa_digest(NULL, N, &digest));
    assert(out[0] == 2.f);
    sc.rate = 0;
    assert(!zspa_doppler(&sc, &src, &ratio));
    assert(!zspa_pan(&sc, src.pos, &pan));
    assert(!zspa_mix(&sc, &src, &voice, 1, mono, N, out, N, NULL));
    assert(!zspa_lowpass_coeff(1000, 0, &coeff));
    assert(!zspa_alias_ok(0, 100, 1));
    sc.rate = 48000;
    sc.head_m = 0;
    assert(!zspa_pan(&sc, src.pos, &pan));
    assert(!zspa_mix(&sc, &src, &voice, 1, mono, N, out, N, NULL));
    sc.head_m = 0.0875;
    sc.ear.up = sc.ear.forward;
    assert(!zspa_basis_ok(&sc.ear));
    assert(!zspa_pan(&sc, src.pos, &pan));
    sc = scene_of(48000, 0.0875);
    assert(!zspa_mix(&sc, &src, &voice, ZSPA_MAX_SOURCES + 1, mono, N, out, N, NULL));
    assert(!zspa_mix(&sc, &src, &voice, 1, mono, N, out, ZSPA_MAX_FRAMES + 1, NULL));
    sc.head_m = 5;
    assert(zspa_pan(&sc, src.pos, &pan));
    assert(pan.left_delay >= (double)(ZSPA_DELAY - 1));
    assert(!zspa_mix(&sc, &src, &voice, 1, mono, N, out, N, NULL));
    assert(out[0] == 2.f);
    sc = scene_of(48000, 0.0875);
    assert(zspa_alias_ok(48000, 1000, 1));
    assert(!zspa_alias_ok(48000, 20000, 2));
    src.bandwidth_hz = 18000;
    src.pos = (zspa_v3){0, 0, -8};
    src.vel = (zspa_v3){0, 0, 120};
    assert(!zspa_mix(&sc, &src, &voice, 1, mono, N, out, N, NULL));
}

static void test_materials(void)
{
    double g0, g1, c0, c1, gm, cm;
    float step[32];
    size_t i;
    assert(zspa_surface(ZSPA_CARPET, &g0, &c0));
    assert(zspa_surface(ZSPA_TILE, &g1, &c1));
    assert(c0 < c1);
    assert(zspa_transition(ZSPA_CARPET, ZSPA_TILE, 0, &gm, &cm));
    assert(gm == g0 && cm == c0);
    assert(zspa_transition(ZSPA_CARPET, ZSPA_TILE, 1, &gm, &cm));
    assert(gm == g1 && cm == c1);
    assert(zspa_footstep(ZSPA_WOOD, 48000, step, 32));
    for (i = 0; i < 32; ++i) assert(step[i] <= 1.f && step[i] >= -1.f);
    assert(step[0] > 0.f);
}

static uint64_t spatial_digest(void)
{
    enum { N = 64 };
    zspa_scene sc = scene_of(48000, 0.0875);
    zspa_source src = source_at((zspa_v3){1, 0, 0}, 1);
    zspa_voice voice;
    float mono[N], out[N * 2];
    uint64_t digest = 0;
    memset(mono, 0, sizeof mono);
    mono[0] = 1.f;
    memset(&voice, 0, sizeof voice);
    assert(zspa_mix(&sc, &src, &voice, 1, mono, N, out, N, &digest));
    return digest;
}

int main(void)
{
    uint64_t digest;
    test_inverse();
    test_ears();
    test_diagonal();
    test_rate(96000);
    test_rate(192000);
    test_distant();
    test_rejected_block();
    test_occlusion();
    test_bound();
    test_doppler();
    test_guards();
    test_materials();
    digest = spatial_digest();
    assert(digest == spatial_digest());
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
