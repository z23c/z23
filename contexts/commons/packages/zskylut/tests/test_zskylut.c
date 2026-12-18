/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#undef NDEBUG
#include <assert.h>
#include "zskylut/zskylut.h"
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

static zsky_trans t;
static zsky_multi m;
static uint64_t digest = UINT64_C(14695981039346656037);

static void record(zsky_color value)
{
    for (int c = 0; c < 3; ++c) {
        double x = value.rgb[c];
        assert(isfinite(x) && x >= 0 && x < 100);
        uint64_t q = (uint64_t)(x * 1e8 + 0.5);
        digest = (digest ^ q) * UINT64_C(1099511628211);
    }
}

static void transmission(void)
{
    const double ray[] = {0.005802, 0.013558, 0.033100};
    const double ozone[] = {0.000650, 0.001881, 0.000085};
    assert(zsky_transmittance(&t));
    for (int y = 0; y < ZSKY_TH; ++y)
        for (int x = 0; x < ZSKY_TW; ++x) {
            record(t.t[y][x]);
            for (int c = 0; c < 3; ++c)
                assert(t.t[y][x].rgb[c] > 0 && t.t[y][x].rgb[c] <= 1);
        }
    zsky_color last;
    assert(zsky_sample(&t, 0, 1, &last));
    for (int c = 0; c < 3; ++c) {
        double tau = ray[c] * 8 * (1 - exp(-100.0 / 8)) +
                     0.00444 * 1.2 * (1 - exp(-100 / 1.2)) + ozone[c] * 15;
        assert(fabs(last.rgb[c] - exp(-tau)) < 1e-3);
    }
    for (int i = 1; i <= 100; ++i) {
        zsky_color s;
        assert(zsky_sample(&t, 0, 1 - i / 100.0, &s));
        for (int c = 0; c < 3; ++c) assert(s.rgb[c] < last.rgb[c]);
        last = s;
    }
}

static void scattering(void)
{
    assert(zsky_scattering(&t, &m));
    for (int y = 0; y < ZSKY_MH; ++y)
        for (int x = 0; x < ZSKY_MW; ++x) {
            zsky_factor s = m.ms[y][x];
            record(s.psi);
            record(s.f);
            for (int c = 0; c < 3; ++c) {
                assert(s.f.rgb[c] >= 0 && s.f.rgb[c] < 1);
                assert(s.psi.rgb[c] < 1);
                if (x >= ZSKY_MW / 2) assert(s.psi.rgb[c] > 0);
            }
        }
}

static void panorama(void)
{
    zsky_view v = {0, 1, 8, 5};
    zsky_pixel sky[40];
    assert(zsky_panorama(&t, &m, v, sky, 40));
    assert(sky[32].light.rgb[2] > 2 * sky[32].light.rgb[0]);
    for (int i = 0; i < 40; ++i) record(sky[i].light);
    v.sun_cos = 0.01;
    assert(zsky_panorama(&t, &m, v, sky, 40));
    assert(sky[16].light.rgb[0] > sky[16].light.rgb[2]);
    for (int i = 0; i < 40; ++i) record(sky[i].light);
}

static void aerial(void)
{
    zsky_view v = {0, 0.3, 4, 3};
    zsky_pixel volume[12 * 33];
    assert(zsky_aerial(&t, &m, v, 32, 33, volume, 12 * 33));
    for (int i = 0; i < 12 * 33; ++i) {
        record(volume[i].light);
        record(volume[i].trans);
        if (i < 12)
            for (int c = 0; c < 3; ++c) {
                assert(volume[i].light.rgb[c] == 0);
                assert(volume[i].trans.rgb[c] == 1);
            }
    }
    for (int z = 1; z <= 32; ++z)
        for (int c = 0; c < 3; ++c) {
            double now = volume[z * 12 + 4].trans.rgb[c];
            double prev = volume[(z - 1) * 12 + 4].trans.rgb[c];
            assert(now > 0 && now < prev && prev - now < 0.04);
        }
}

static void guards(void)
{
    zsky_view v = {0, 1, 1, 2};
    zsky_pixel p[4] = {0};
    zsky_color s;
    assert(!zsky_transmittance(NULL));
    assert(!zsky_sample(&t, NAN, 0, &s));
    assert(!zsky_sample(&t, 0, 1, &t.t[0][0]));
    assert(!zsky_scattering(NULL, &m));
    assert(!zsky_scattering(&t, (zsky_multi *)(void *)&t));
    assert(!zsky_panorama(&t, &m, v, NULL, 2));
    assert(!zsky_panorama(&t, &m, v, (zsky_pixel *)(void *)&m.ms[1][0], 2));
    assert(!zsky_aerial(&t, &m, v, NAN, 2, p, 4));
    assert(!zsky_aerial(&t, &m, v, 10, 2, p, 3));
    assert(!zsky_aerial(&t, &m, v, 10, SIZE_MAX, p, SIZE_MAX));
    v.width = SIZE_MAX / 2;
    assert(!zsky_panorama(&t, &m, v, p, SIZE_MAX));
    v.width = 1;
    v.sun_cos = NAN;
    assert(!zsky_panorama(&t, &m, v, p, 4));
}

int main(void)
{
    transmission();
    scattering();
    panorama();
    aerial();
    guards();
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
