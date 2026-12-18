/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#undef NDEBUG
#include <assert.h>
#include "zwavmix/zwavmix.h"

#include <inttypes.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static const double k_pi = 3.14159265358979323846;
static const double k_q = 0.7071067811865476;

static double quiet_nan(void)
{
    uint64_t bits = UINT64_C(0x7ff8000000000000);
    double x;
    memcpy(&x, &bits, sizeof x);
    return x;
}

static uint64_t fnv_mix(uint64_t h, uint64_t v)
{
    int i;
    for (i = 0; i < 8; i++) {
        h ^= (uint64_t)((v >> (8 * i)) & 0xffu);
        h *= UINT64_C(1099511628211);
    }
    return h;
}

static uint64_t test_pan(void)
{
    int i;
    double bus[2];
    double frame[2];
    double gain = 0.0;
    double l = 7.0;
    double r = 9.0;
    assert(zwavmix_equal_power(2.0, &l, &r) == 0);
    assert(l == 7.0);
    assert(r == 9.0);
    assert(zwavmix_equal_power(0.0, NULL, &r) == 0);
    for (i = 0; i <= 2000; i++) {
        double pan = -1.0 + (double)i / 1000.0;
        double p;
        assert(zwavmix_equal_power(pan, &l, &r) == 1);
        p = l * l + r * r;
        assert(fabs(p - 1.0) < 1e-12);
    }
    assert(zwavmix_rolloff(4.0, 1.0, 1.0, &gain) == 1);
    assert(fabs(gain - 0.25) < 1e-15);
    assert(zwavmix_rolloff(0.5, 1.0, 1.0, &gain) == 1);
    assert(gain == 1.0);
    assert(zwavmix_bus_clear(bus, 2) == 1);
    assert(zwavmix_bus_add_spatial(bus, 2, 1.0, -1.0, 0.0, 1.0, 1.0) == 1);
    assert(fabs(bus[0] - 1.0) < 1e-12);
    assert(fabs(bus[1]) < 1e-12);
    frame[0] = 0.5;
    frame[1] = -0.25;
    assert(zwavmix_bus_add(bus, frame, 2, 2.0) == 1);
    assert(fabs(bus[0] - 2.0) < 1e-12);
    assert(fabs(bus[1] + 0.5) < 1e-12);
    assert(zwavmix_bus_add(NULL, frame, 2, 1.0) == 0);
    return 2001;
}

static void test_biquad_overflow(void)
{
    /* Force overflow in y, next_z1 and next_z2 respectively. */
    const struct zwavmix_biquad cases[] = {
        {.b0 = 2.0, .z1 = 0.25, .z2 = -0.5},
        {.b1 = 2.0, .z1 = 0.25, .z2 = -0.5},
        {.b2 = 2.0, .z1 = 0.25, .z2 = -0.5},
    };
    const double bad[] = {0.5, 1e308};
    const double good[] = {0.5, -0.25};
    double out[2];
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        struct zwavmix_biquad bq = cases[i];
        assert(zwavmix_biquad_process(&bq, bad, out, 2) == 0);
        assert(bq.z1 == cases[i].z1 && bq.z2 == cases[i].z2);
        assert(zwavmix_biquad_tick(&bq, bad[1]) == 0.0);
        assert(bq.z1 == cases[i].z1 && bq.z2 == cases[i].z2);
        assert(zwavmix_biquad_process(&bq, good, out, 2) == 1);
        assert(out[0] == 0.5 * bq.b0 + cases[i].z1);
        assert(out[1] == -0.25 * bq.b0 + 0.5 * bq.b1 + cases[i].z2);
    }
}

static uint64_t test_biquad(void)
{
    struct zwavmix_biquad bq;
    double db = 99.0;
    double target;
    double tiny[4];
    double zeros[16];
    double out[16];
    int i;
    assert(zwavmix_biquad_design(NULL, ZWAVMIX_BQ_LPF, 48000.0, 1000.0, k_q,
                                 0.0) == 0);
    assert(zwavmix_biquad_design(&bq, ZWAVMIX_BQ_LPF, 48000.0, 1000.0, k_q,
                                 0.0) == 1);
    assert(zwavmix_biquad_response_db(&bq, 0.0, 48000.0, &db) == 1);
    assert(fabs(db) < 1e-6);
    assert(zwavmix_biquad_response_db(&bq, 1000.0, 48000.0, &db) == 1);
    target = -10.0 * log10(2.0);
    assert(fabs(target + 3.01) < 0.01);
    assert(fabs(db - target) < 0.05);
    assert(zwavmix_biquad_response_db(&bq, 8000.0, 48000.0, &db) == 1);
    assert(db < -20.0);
    for (i = 0; i < 4; i++)
        tiny[i] = 0.0;
    tiny[0] = 1e-30;
    assert(zwavmix_biquad_process(&bq, tiny, out, 4) == 1);
    for (i = 0; i < 16; i++)
        zeros[i] = 0.0;
    assert(zwavmix_biquad_process(&bq, zeros, out, 16) == 1);
    assert(bq.z1 == 0.0);
    assert(bq.z2 == 0.0);
    assert(zwavmix_biquad_design(&bq, ZWAVMIX_BQ_LOWSHELF, 48000.0, 1000.0,
                                 k_q, 6.0) == 1);
    assert(zwavmix_biquad_response_db(&bq, 0.0, 48000.0, &db) == 1);
    assert(fabs(db - 6.0) < 1e-4);
    assert(zwavmix_biquad_design(&bq, ZWAVMIX_BQ_HIGHSHELF, 48000.0, 1000.0,
                                 k_q, 6.0) == 1);
    assert(zwavmix_biquad_response_db(&bq, 0.0, 48000.0, &db) == 1);
    assert(fabs(db) < 1e-4);
    assert(zwavmix_biquad_design(&bq, ZWAVMIX_BQ_HPF, 48000.0, 1000.0, k_q,
                                 0.0) == 1);
    assert(zwavmix_biquad_design(&bq, ZWAVMIX_BQ_BPF, 48000.0, 1000.0, k_q,
                                 0.0) == 1);
    assert(zwavmix_biquad_design(&bq, ZWAVMIX_BQ_PEAK, 48000.0, 1000.0, k_q,
                                 0.0) == 1);
    assert(zwavmix_biquad_response_db(NULL, 0.0, 48000.0, &db) == 0);
    return (uint64_t)(llround(-target * 100.0));
}

static void fill_sine(double *dst, size_t n, double amp)
{
    size_t i;
    for (i = 0; i < n; i++)
        dst[i] = amp * sin(2.0 * k_pi * (double)i / (double)n);
}

static uint64_t test_comp(void)
{
    struct zwavmix_comp c;
    double in[64];
    double out[64];
    double g_lo = 1.0;
    double g_knee = 0.0;
    double g_hot = 0.0;
    double peak = 0.0;
    double expect;
    double level;
    double gdb;
    size_t i;
    size_t peak_i = 0;
    int quiet = 1;
    assert(zwavmix_comp_init(&c, -18.0, 4.0, 6.0, 1.0, 1e-4, 0.0) == 1);
    assert(zwavmix_comp_gain_db(&c, -80.0, &g_lo) == 1);
    assert(g_lo == 0.0);
    assert(zwavmix_comp_gain_db(&c, c.threshold_db, &g_knee) == 1);
    assert(g_knee < 0.0);
    assert(zwavmix_comp_gain_db(&c, 0.0, &g_hot) == 1);
    expect = (0.0 - c.threshold_db) * (1.0 / c.ratio - 1.0);
    assert(fabs(g_hot - expect) < 1e-12);
    fill_sine(in, 64, 0.01);
    assert(zwavmix_comp_process(&c, in, out, 64) == 1);
    for (i = 0; i < 64; i++) {
        if (out[i] != in[i])
            quiet = 0;
        assert(isfinite(out[i]));
    }
    assert(quiet == 1);
    assert(zwavmix_comp_init(&c, -18.0, 4.0, 6.0, 1.0, 1e-4, 0.0) == 1);
    fill_sine(in, 64, 1.0);
    for (i = 0; i < 64; i++) {
        if (fabs(in[i]) > peak) {
            peak = fabs(in[i]);
            peak_i = i;
        }
    }
    assert(zwavmix_comp_process(&c, in, out, 64) == 1);
    level = 20.0 * log10(peak);
    gdb = (level - c.threshold_db) * (1.0 / c.ratio - 1.0);
    expect = peak * pow(10.0, gdb / 20.0);
    assert(fabs(out[peak_i] - expect) < 1e-6);
    for (i = 0; i < 64; i++) {
        assert(isfinite(out[i]));
        assert(fabs(out[i]) <= 1.0);
    }
    assert(zwavmix_comp_init(&c, 40.0, 1.0, 0.0, 1.0, 1.0, 0.0) == 1);
    fill_sine(in, 64, 1.5);
    out[0] = 3.0;
    in[3] = quiet_nan();
    assert(zwavmix_comp_process(&c, in, out, 64) == 0);
    assert(out[0] == 3.0);
    in[3] = 0.0;
    assert(zwavmix_comp_process(&c, in, out, 64) == 1);
    peak = 0.0;
    for (i = 0; i < 64; i++) {
        assert(isfinite(out[i]));
        assert(fabs(out[i]) <= 1.0);
        if (fabs(out[i]) > peak)
            peak = fabs(out[i]);
    }
    assert(peak == 1.0);
    return 1;
}

static uint64_t test_identity(void)
{
    struct zwavmix_doppler d;
    double in[80];
    double out[64];
    double y = 0.0;
    size_t i;
    size_t wrote = 0;
    for (i = 0; i < 64; i++)
        in[i] = (double)i * 0.125 - 1.5;
    assert(zwavmix_doppler_init(&d, 1.0, 0.0) == 1);
    assert(zwavmix_doppler_process(&d, in, 64, out, 64, &wrote) == 1);
    assert(wrote == 64);
    for (i = 0; i < 64; i++)
        assert(out[i] == in[i]);
    for (i = 0; i < 80; i++)
        in[i] = sin(2.0 * k_pi * (double)i / 64.0);
    assert(zwavmix_doppler_init(&d, 2.0, 0.0) == 1);
    assert(zwavmix_doppler_process(&d, in, 80, out, 32, &wrote) == 1);
    for (i = 0; i < 32; i++)
        assert(out[i] == in[2 * i]);
    assert(zwavmix_hermite(9.0, 3.5, 7.0, -1.0, 0.0, &y) == 1);
    assert(y == 3.5);
    assert(zwavmix_hermite(0.0, 0.0, 0.0, 0.0, 0.0, NULL) == 0);
    return 1;
}

static uint64_t test_shift(void)
{
    struct zwavmix_doppler d;
    double in[160];
    double out[48];
    double max_err = 0.0;
    double max_wrong = 0.0;
    size_t i;
    size_t wrote = 0;
    for (i = 0; i < 160; i++)
        in[i] = sin(2.0 * k_pi * (double)i / 64.0);
    assert(zwavmix_doppler_init(&d, 1.5, 0.0) == 1);
    assert(zwavmix_doppler_process(&d, in, 160, out, 48, &wrote) == 1);
    for (i = 0; i < 48; i++) {
        double pos = 1.5 * (double)i;
        double want = sin(2.0 * k_pi * pos / 64.0);
        double wrong = sin(2.0 * k_pi * (double)i / 64.0);
        double err = fabs(out[i] - want);
        double miss = fabs(out[i] - wrong);
        if (err > max_err)
            max_err = err;
        if (miss > max_wrong)
            max_wrong = miss;
    }
    assert(max_err < 1e-3);
    assert(max_wrong > 0.2);
    assert(zwavmix_doppler_init(&d, 1.0, 0.5) == 1);
    assert(zwavmix_doppler_set_ratio(&d, 2.0) == 1);
    assert(zwavmix_doppler_process(&d, in, 160, out, 1, &wrote) == 1);
    assert(d.ratio == 1.5);
    assert(d.pos == 1.5);
    return 1;
}

static uint64_t test_guards(void)
{
    struct zwavmix_doppler d;
    double in[32];
    double out[32];
    size_t i;
    size_t wrote = 99;
    for (i = 0; i < 32; i++)
        in[i] = 0.25;
    assert(zwavmix_doppler_init(&d, 1.0, 0.0) == 1);
    assert(zwavmix_doppler_process(NULL, in, 8, out, 8, &wrote) == 0);
    assert(wrote == 99);
    assert(zwavmix_doppler_process(&d, NULL, 8, out, 8, &wrote) == 0);
    assert(zwavmix_doppler_process(&d, in, 8, NULL, 8, &wrote) == 0);
    assert(zwavmix_doppler_process(&d, in, 8, out, 8, NULL) == 0);
    assert(zwavmix_doppler_process(&d, in, 4, out, 8, &wrote) == 0);
    assert(wrote == 0);
    assert(zwavmix_doppler_process(&d, in, 32, in, 8, &wrote) == 0);
    assert(wrote == 0);
    in[5] = quiet_nan();
    assert(zwavmix_doppler_init(&d, 1.0, 0.0) == 1);
    assert(zwavmix_doppler_process(&d, in, 32, out, 8, &wrote) == 0);
    assert(wrote == 0);
    in[5] = 0.25;
    assert(zwavmix_doppler_init(&d, 1e300, 0.0) == 1);
    assert(zwavmix_doppler_process(&d, in, 32, out, 8, &wrote) == 0);
    assert(wrote == 0);
    assert(zwavmix_doppler_init(NULL, 1.0, 0.0) == 0);
    assert(zwavmix_doppler_set_ratio(&d, -2.0) == 0);
    return 1;
}

int main(void)
{
    uint64_t digest = UINT64_C(14695981039346656037);
    digest = fnv_mix(digest, test_pan());
    test_biquad_overflow();
    digest = fnv_mix(digest, test_biquad());
    digest = fnv_mix(digest, test_comp());
    digest = fnv_mix(digest, test_identity());
    digest = fnv_mix(digest, test_shift());
    digest = fnv_mix(digest, test_guards());
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
