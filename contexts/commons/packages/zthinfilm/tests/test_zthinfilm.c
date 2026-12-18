/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zthinfilm/zthinfilm.h"
#include <inttypes.h>
#include <stdio.h>

#undef NDEBUG
#include <assert.h>
#include <float.h>
#include <math.h>

static uint64_t digest = UINT64_C(14695981039346656037);

static void record(double r)
{
    assert(isfinite(r) && fabs(r) < 100);
    uint32_t v = (uint32_t)llround((r+100)*1e6);
    for (int i = 0; i < 4; ++i) {
        digest = (digest ^ (v & 255)) * UINT64_C(1099511628211);
        v >>= 8;
    }
}

static double sample(zthinfilm_stack s, double wavelength, double mu)
{
    double r;
    assert(zthinfilm_airy(&s, wavelength, mu, &r));
    assert(r >= 0 && r <= 1);
    return r;
}

static void interfaces(void)
{
    zthinfilm_amplitudes f;
    assert(zthinfilm_fresnel(1e-6, 1e-6, DBL_TRUE_MIN, 0, &f));
    assert(f.rs == -1 && f.rp == -1 && f.ts == 0 && f.tp == 0);
    assert(zthinfilm_fresnel(1, 1.5, 0, 1, &f));
    assert(cabs(f.rs+0.2) < 1e-14 && cabs(f.rp-0.2) < 1e-14);
    assert(cabs(f.ts-0.8) < 1e-14 && cabs(f.tp-0.8) < 1e-14);
    assert(zthinfilm_fresnel(1, 1.5, 0, 1/sqrt(3.25), &f));
    assert(cabs(f.rp) < 1e-14);
    assert(zthinfilm_fresnel(1, 1, 2, 1, &f));
    assert(cabs(f.rs-(-0.5-0.5*I)) < 1e-14 && cabs(f.rp+f.rs) < 1e-14);
    assert(cabs(f.ts-(0.5-0.5*I)) < 1e-14 && cabs(f.tp-f.ts) < 1e-14);
    assert(zthinfilm_fresnel(1.5, 1, 0, 0.5, &f));
    double complex q = I*sqrt(0.6875);
    assert(cabs(f.rs-(0.75-q)/(0.75+q)) < 1e-14);
    assert(cabs(f.rp-(0.5-1.5*q)/(0.5+1.5*q)) < 1e-14);
    assert(cabs(f.ts-1-f.rs) < 1e-14 && cabs(f.tp-1.5*(1+f.rp)) < 1e-14);
    record(cimag(f.rp));
}

static void signed_zero_tir(void)
{
    zthinfilm_amplitudes a, b;
    assert(zthinfilm_fresnel(1.5, 1, +0.0, 0.5, &a));
    assert(zthinfilm_fresnel(1.5, 1, -0.0, 0.5, &b));
    assert(a.rs == b.rs && a.rp == b.rp);
    assert(a.ts == b.ts && a.tp == b.tp);

    zthinfilm_stack s = {1.5, 1.4, 1, +0.0, 320};
    double r = sample(s, 550, 0.5);
    s.extinction = -0.0;
    assert(sample(s, 550, 0.5) == r);
}

static void bare(zthinfilm_stack s)
{
    for (int i = 0; i <= 1000; ++i) {
        double mu = i/1000.0;
        zthinfilm_amplitudes f;
        assert(zthinfilm_fresnel(s.ambient, s.base, s.extinction, mu, &f));
        double expected = 0.5*(creal(f.rs*conj(f.rs))+creal(f.rp*conj(f.rp)));
        double r = sample(s, 530, mu);
        assert(fabs(r-expected) < 1e-10);
        record(r);
    }
}

static void conductor(void)
{
    zthinfilm_stack s = {1, 1.5, 0.4, 2.3, 137};
    double complex n = s.base + I*s.extinction;
    double complex back = (s.film-n)/(s.film+n);
    double complex wave = back*cexp(I*4*acos(-1)*s.film*s.thickness_nm/520);
    double complex r = (-0.2+wave)/(1-0.2*wave);
    assert(fabs(sample(s, 520, 1)-creal(r*conj(r))) < 1e-13);
    assert(sample(s, 520, 1e-12) > 1-1e-10);
}

static void limits(void)
{
    bare((zthinfilm_stack){1, 1.33, 1.5, 0, 0});
    bare((zthinfilm_stack){1, 1.6, 0.25, 3.1, 0});
    bare((zthinfilm_stack){1.5, 1.1, 1, 0, 0});
    zthinfilm_stack s = {1, sqrt(1.5), 1.5, 0, 550/(4*sqrt(1.5))};
    assert(sample(s, 550, 1) < 1e-12);
    assert(fabs(sample(s, 275, 1)-0.04) < 1e-14);
    assert(sample(s, 550, 1e-12) > 1-1e-10);
    assert(sample(s, 550, 0) == 1);
    s = (zthinfilm_stack){1.5, 1, 1.5, 0, 30};
    double r = sample(s, 550, 0.5);
    assert(r > 0 && r < 1);
    s.thickness_nm = 3000;
    assert(sample(s, 550, 0.5) > 1-1e-12);
    double critical = sqrt(1.25)/1.5;
    assert(fabs(sample(s, 550, critical)-sample(s, 550, critical+1e-12)) < 1e-8);
}

static void sweep(zthinfilm_stack s)
{
    for (int d = 0; d <= 3000; d += 50) {
        s.thickness_nm = d;
        for (int i = 0; i <= 20; ++i)
            for (int nm = 380; nm <= 780; ++nm)
                record(sample(s, nm, i/20.0));
    }
}

static zthinfilm_rgb compare_colors(zthinfilm_stack s)
{
    zthinfilm_rgb a, b;
    for (int i = 1; i <= 5; ++i) {
        double mu = i/5.0;
        assert(zthinfilm_fast(&s, mu, &a) && zthinfilm_reference(&s, mu, &b));
        assert(fabs(a.r-b.r) < 0.01 && fabs(a.g-b.g) < 0.01 && fabs(a.b-b.b) < 0.01);
        record(a.r);
        record(b.b);
    }
    return b;
}

static void colors(void)
{
    zthinfilm_stack s = {1, 1.45, 0.25, 3.1, 320};
    zthinfilm_rgb b = compare_colors(s);
    assert(fabs(b.r-1.0264) < 0.0001 && fabs(b.g-0.8642) < 0.0001);
    const double thick[] = {1200, 2400, 2500};
    for (size_t i = 0; i < sizeof thick / sizeof thick[0]; ++i) {
        zthinfilm_stack film = s;
        film.thickness_nm = thick[i];
        compare_colors(film);
    }
    double f, reverse;
    assert(zthinfilm_ggx(&s, 550, 0.5, 1, 1, 1, 1, &f));
    assert(fabs(f-sample(s, 550, 1)/acos(-1)) < 1e-14);
    assert(zthinfilm_ggx(&s, 550, 0.3, 0.4, 0.8, 0.75, 0.8, &f));
    assert(zthinfilm_ggx(&s, 550, 0.3, 0.8, 0.4, 0.75, 0.8, &reverse));
    assert(f == reverse && f > 0);
    record(f);
}

static void guards(void)
{
    zthinfilm_stack s = {1, 1.33, 1, 0, 400};
    double r = -1;
    zthinfilm_rgb rgb;
    zthinfilm_amplitudes f;
    assert(!zthinfilm_fresnel(1, 1, 0, 1, NULL));
    assert(!zthinfilm_fresnel(1, 1, -1, 1, &f));
    assert(!zthinfilm_airy(NULL, 550, 1, &r));
    assert(!zthinfilm_airy(&s, 550, 1, NULL));
    assert(!zthinfilm_airy(&s, 550, 1, &s.base) && s.base == 1);
    assert(!zthinfilm_airy(&s, 0, 1, &r));
    assert(!zthinfilm_airy(&s, NAN, 1, &r));
    assert(!zthinfilm_fast(&s, 1, NULL));
    assert(!zthinfilm_reference(&s, NAN, &rgb));
    assert(!zthinfilm_ggx(&s, 550, 0, 1, 1, 1, 1, &r));
    assert(!zthinfilm_ggx(&s, 550, 0.1, DBL_TRUE_MIN, DBL_TRUE_MIN, 1, 1, &r));
    s.thickness_nm = DBL_MAX;
    assert(!zthinfilm_airy(&s, 550, 1, &r) && r == -1);
    s.film = NAN;
    assert(!zthinfilm_fast(&s, 1, &rgb));
}

int main(void)
{
    interfaces();
    signed_zero_tir();
    conductor();
    limits();
    sweep((zthinfilm_stack){1, 1.33, 1, 0, 0});
    sweep((zthinfilm_stack){1, 1.45, 0.25, 3.1, 0});
    sweep((zthinfilm_stack){1.6, 1.1, 2.3, 0.7, 0});
    colors();
    guards();
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
