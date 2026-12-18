// SPDX-License-Identifier: Apache-2.0
#include "zwater/zwater.h"
#include <assert.h>
#include <float.h>
#include <math.h>
#include <stdio.h>

static void sweep(double n1, double n2)
{
    for (int i = 0; i <= 9000; ++i) {
        double a = i*acos(-1)/18000;
        zwtr_interface face = {{sin(a), 0, -cos(a)}, {0, 0, 1}, n1, n2};
        zwtr_ray ray;
        assert(zwtr_refract(&face, &ray));
        assert(fabs(ray.R + ray.T - 1) < 1e-12);
        assert(ray.R >= 0 && ray.R <= 1);
        assert(fabs(ray.reflected.z - cos(a)) < 1e-12);
        assert(ray.tir == (n1*sin(a) > n2));
        if (ray.tir) {
            assert(ray.R == 1 && ray.T == 0);
            assert(ray.transmitted.x == 0 && ray.transmitted.y == 0 && ray.transmitted.z == 0);
            continue;
        }
        double s = ray.transmitted.x, c = -ray.transmitted.z;
        assert(fabs(n1*sin(a) - n2*s) < 1e-12);
        assert(fabs(s*s + c*c - 1) < 1e-12);
        double rs = (n1*cos(a)-n2*c)/(n1*cos(a)+n2*c);
        double rp = (n2*cos(a)-n1*c)/(n2*cos(a)+n1*c);
        assert(fabs(ray.R - (rs*rs + rp*rp)/2) < 1e-12);
    }
}

static void scaled_directions(void)
{
    zwtr_interface face = {{DBL_MAX, DBL_MAX, 0},
                           {-DBL_TRUE_MIN, -DBL_TRUE_MIN, 0}, 1e16, 1};
    zwtr_ray ray;
    assert(zwtr_refract(&face, &ray) && !ray.tir);
    assert(fabs(ray.transmitted.x - sqrt(0.5)) < 1e-12);
    assert(fabs(ray.transmitted.y - sqrt(0.5)) < 1e-12);
    assert(ray.transmitted.z == 0);
}

static void absorption(void)
{
    for (int i = 0; i < 3; ++i) {
        zwtr_band b = {zwtr_pool_rgb[i], 3, 0.7};
        zwtr_light l;
        assert(zwtr_absorb(&b, &l));
        assert(fabs(l.transmission - exp(-3*b.sigma_t)) < 1e-12);
        assert(fabs(l.scatter - 0.7*(1-l.transmission)) < 1e-12);
        if (i == 0)
            assert(l.transmission < 0.30);
        if (i == 2)
            assert(l.transmission > 0.85);
        b.depth = 0;
        assert(zwtr_absorb(&b, &l) && l.transmission == 1 && l.scatter == 0);
        b.depth = 1e6;
        assert(zwtr_absorb(&b, &l) && l.transmission == 0 && l.scatter == 0.7);
    }
}

static void tile(double time)
{
    zwtr_pool p = {0, 0, time, 2, 0.041, 3};
    double sum = 0, lo = 1, hi = 1;
    for (int i = 0; i < 128; ++i) {
        for (int j = 0; j < 128; ++j) {
            p.x = i/64.0;
            p.y = j/64.0;
            zwtr_sample s;
            assert(zwtr_caustic(&p, &s));
            assert(s.foam >= 0 && s.foam <= 1);
            assert(fabs(hypot(hypot(s.normal.x, s.normal.y), s.normal.z)-1) < 1e-12);
            sum += s.intensity;
            lo = fmin(lo, s.intensity);
            hi = fmax(hi, s.intensity);
        }
    }
    double mean = sum/(128*128);
    printf("time %.2f min %.6f max %.6f mean %.9f\n", time, lo, hi, mean);
    assert(hi > 1.3 && lo < 0.7 && fabs(mean-1) <= 0.05);
}

static void reference(void)
{
    zwtr_pool p = {0, 0, 0, 2, 0, 3};
    zwtr_sample s = {{0, 0, 1}, 1, 0};
    assert(zwtr_digest(&s) == UINT64_C(0x580dd28da39fbba5));
    assert(zwtr_caustic(&p, &s) && s.intensity == 1 && s.foam == 0);
    p.depth = 0;
    assert(zwtr_caustic(&p, &s) && s.foam > 0);
    p.depth = 3;
    p.amplitude = 0.041;
    assert(zwtr_caustic(&p, &s));
    double f = 3*(1-1/1.333)*p.amplitude*acos(-1)*acos(-1);
    assert(fabs(s.intensity - 1/((1-1.32*f)*(1-1.192*f))) < 1e-12);
    uint64_t digest = zwtr_digest(&s);
    p.x += p.period;
    assert(zwtr_caustic(&p, &s) && zwtr_digest(&s) == digest);
}

static void invalid(void)
{
    union { zwtr_interface face; zwtr_ray ray; } a = {{{0,0,-1},{0,0,1},1,1.333}};
    union { zwtr_band band; zwtr_light light; } b = {{1,1,1}};
    union { zwtr_pool pool; zwtr_sample sample; } c = {{0,0,0,2,0,3}};
    assert(!zwtr_refract(&a.face, &a.ray));
    assert(!zwtr_absorb(&b.band, &b.light));
    assert(!zwtr_caustic(&c.pool, &c.sample));
    zwtr_ray ray = {.R = 7};
    zwtr_light light = {7,0};
    zwtr_sample sample = {.intensity = 7};
    a.face.n1 = 0;
    assert(!zwtr_refract(&a.face, &ray));
    a.face.n1 = -1;
    assert(!zwtr_refract(&a.face, &ray));
    a.face.n1 = NAN;
    assert(!zwtr_refract(&a.face, &ray));
    b.band.depth = -1;
    assert(!zwtr_absorb(&b.band, &light));
    b.band.depth = INFINITY;
    assert(!zwtr_absorb(&b.band, &light));
    c.pool.depth = -1;
    assert(!zwtr_caustic(&c.pool, &sample));
    c.pool.depth = 3;
    c.pool.amplitude = 1;
    assert(!zwtr_caustic(&c.pool, &sample));
    c.pool.amplitude = NAN;
    assert(!zwtr_caustic(&c.pool, &sample));
    assert(ray.R == 7 && light.transmission == 7 && sample.intensity == 7);
}

int main(void)
{
    sweep(1, 1.333);
    sweep(1.333, 1);
    scaled_directions();
    absorption();
    reference();
    tile(0);
    tile(0.37);
    tile(1e6); // unreduced temporal phase stalls Newton
    invalid();
    puts("zwater passed");
    return 0;
}
