// SPDX-License-Identifier: Apache-2.0
#include "zatmo/zatmo.h"
#include <assert.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

static void colors(zatm_model m)
{
    zatm_rgb exact, vertical, sunset;
    assert(zatm_vertical(m.profile, &exact));
    assert(zatm_transmittance(m, 6360, 1, &vertical));
    for (int i = 0; i < 3; ++i) {
        double error = fabs(vertical.c[i] - exact.c[i]);
        printf("Vertical channel %d error %.9g\n", i, error);
        assert(error < 1e-4);
    }
    assert(zatm_transmittance(m, 6360, sin(acos(-1)/90), &sunset));
    assert(sunset.c[0] > 2.5*sunset.c[2]);
    zatm_camera c = {6360, sqrt(0.75), true};
    zatm_rgb sky[9];
    assert(zatm_skyview(m, c, (zatm_grid){sky,3,3,9}));
    assert(sky[6].c[2] > 1.8*sky[6].c[0]);
    assert(zatm_transmittance(m, 6360, -0.001, &vertical));
    assert(vertical.c[0] == 0);
    assert(zatm_transmittance(m, 6460, 1, &vertical));
    assert(vertical.c[0] == 1);
}

static void twilight(zatm_model m)
{
    for (size_t j = 0; j < m.factor.capacity; ++j)
        for (int i = 0; i < 3; ++i) {
            double f = m.factor.data[j].c[i];
            assert(f >= 0 && f < 0.99);
        }
    zatm_sample single, multi;
    zatm_camera c = {6360, -0.035, false};
    assert(zatm_trace(m, c, 0, 0, 2000, &single));
    c.multiple = true;
    assert(zatm_trace(m, c, 0, 0, 2000, &multi));
    for (int i = 0; i < 3; ++i) {
        assert(single.inscatter.c[i] >= 0);
        assert(multi.inscatter.c[i] > single.inscatter.c[i]);
    }
    printf("Twilight green %.9g to %.9g\n", single.inscatter.c[1], multi.inscatter.c[1]);
}

static void perspective(zatm_model m)
{
    zatm_sample fog[9*17];
    zatm_camera c = {6360, 0.5, true};
    assert(zatm_aerial(m, c, (zatm_volume){fog,3,3,17,9*17,100}));
    for (int j = 0; j < 9*17; ++j)
        for (int i = 0; i < 3; ++i) {
            double t = fog[j].transmittance.c[i], l = fog[j].inscatter.c[i];
            assert(t >= 0 && isfinite(l));
            if (j < 9) {
                assert(t == 1 && l == 0);
            } else {
                assert(t <= fog[j-9].transmittance.c[i]);
                assert(l >= fog[j-9].inscatter.c[i]);
            }
        }
    zatm_sample end;
    assert(zatm_trace(m, c, 0, 0, 100, &end));
    assert(end.inscatter.c[0] > 0 && end.transmittance.c[0] < 1);
    assert(fabs(end.inscatter.c[0]-fog[16*9+3].inscatter.c[0]) < 1e-12);
}

static void orbit(zatm_model m)
{
    zatm_camera c = {7000, 0.8, true};
    zatm_sample s, edge;
    assert(zatm_trace(m, c, 0, 0, 10000, &s));
    assert(s.transmittance.c[0] == 1 && s.inscatter.c[0] == 0);
    assert(zatm_trace(m, c, -1, 0, 540, &s));
    assert(s.transmittance.c[0] == 1);
    assert(zatm_trace(m, c, -1, 0, 10000, &s));
    c.radius = 6460;
    assert(zatm_trace(m, c, -1, 0, 10000, &edge));
    assert(s.inscatter.c[1] > 0);
    assert(fabs(edge.inscatter.c[1]-s.inscatter.c[1]) < 1e-12);
}

static void invalid(zatm_model m)
{
    zatm_sample s;
    zatm_camera c = {6360, 0, true};
    assert(!zatm_trace(m, c, NAN, 0, 1, &s));
    assert(!zatm_trace(m, c, 0, 0, INFINITY, &s));
    assert(!zatm_skyview(m, c, m.factor));
    assert(!zatm_transmittance(m, 6360, 1, m.psi.data+1));
    assert(!zatm_aerial(m, c, (zatm_volume){&s,SIZE_MAX,2,2,1,1}));
    zatm_model bad = m;
    bad.psi.data = m.transmission.data+1;
    assert(!zatm_precompute(bad));
    bad = m;
    bad.factor.capacity--;
    assert(!zatm_precompute(bad));
    bad = m;
    bad.profile.top = m.profile.ground;
    assert(!zatm_precompute(bad));
    m.profile.mie.c[0] = -0.1;
    assert(!zatm_precompute(m));
    m.profile.mie.c[0] = NAN;
    assert(!zatm_precompute(m));
}

static void digest(zatm_model m)
{
    static const uint8_t expected[32] = {
        0x45,0x65,0x45,0xdd,0x87,0x72,0x91,0xac,0x1c,0x7b,0x1e,0x9f,0xbe,0xf9,0xae,0x1f,
        0xc8,0xe1,0xee,0xfe,0x1f,0x30,0x9e,0xc5,0x6a,0x50,0x88,0xbc,0xbe,0x9f,0x93,0x85
    };
    zatm_rgb zero[6] = {0};
    uint8_t a[32], b[32];
    assert(zatm_digest(zero, 6, a));
    assert(memcmp(a, expected, 32) == 0);
    zero[0].c[0] = -0.0;
    assert(zatm_digest(zero, 6, b));
    assert(memcmp(a, b, 32) != 0);
    zero[0].c[0] = INFINITY;
    assert(!zatm_digest(zero, 6, b));
    zero[0].c[0] = 0;
    assert(!zatm_digest(zero, 6, (uint8_t *)zero));
    assert(!zatm_digest((const void *)((const char *)zero+1), 1, a));
    assert(zatm_digest(m.psi.data, m.psi.capacity, a));
    assert(zatm_precompute(m));
    assert(zatm_digest(m.psi.data, m.psi.capacity, b));
    assert(memcmp(a, b, 32) == 0);
}

int main(void)
{
    static zatm_rgb t[128*48], psi[33*16], f[33*16];
    zatm_model m = {zatm_standard(), {t,128,48,128*48},
                    {psi,33,16,33*16}, {f,33,16,33*16}};
    assert(zatm_precompute(m));
    colors(m);
    twilight(m);
    perspective(m);
    orbit(m);
    invalid(m);
    digest(m);
    puts("zatmo passed");
    return 0;
}
