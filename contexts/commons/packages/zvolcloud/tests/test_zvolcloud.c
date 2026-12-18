/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zvolcloud/zvolcloud.h"
#undef NDEBUG
#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

static const zvc_ray ray = {{0,0,0},{0,1,0},{0,1,0},1,1,3,32,8};
static const zvc_field slab = {ZVC_UNIFORM,17,0.5,2.5};

static void phase_integral(void)
{
    /* Simpson weights on cosine, with exact azimuth integration. */
    const int n = 4096;
    double sum = zvc_phase(-1)+zvc_phase(1);
    for (int i = 1; i < n; ++i)
        sum += (i%2 ? 4 : 2)*zvc_phase(2.0*i/n-1);
    double integral = 2*acos(-1.0)*sum*2/(3*n);
    assert(fabs(integral-1) < 1e-4);
    assert(zvc_phase(1) > zvc_phase(-1));
    assert(zvc_phase(-1) > zvc_phase(0));
}

static void transmission(void)
{
    zvc_ray r = ray;
    double last = 1;
    for (unsigned i = 0; i <= 32; ++i) {
        r.length = i*0.125;
        r.steps = i+1;
        zvc_result out;
        assert(zvc_march(slab,r,&out));
        double expected = exp(-1.25*r.length);
        assert(fabs(out.transmittance-expected) < 1e-5);
        double shadow = zvc_shadow(slab,r.origin,r.sun,r.length,r.steps);
        assert(fabs(shadow-expected) < 1e-10);
        assert(shadow >= 0 && shadow <= last);
        last = shadow;
    }
}

static void energy(zvc_result s, double flux)
{
    assert(s.transmittance >= 0 && s.transmittance <= 1);
    assert(s.scatter >= 0 && s.scatter <= flux*(1-s.transmittance)+1e-12);
    for (unsigned i = 0; i < 3; ++i)
        assert(s.rgb[i] >= 0 && s.rgb[i] <= flux);
}

static void lighting(void)
{
    zvc_ray r = ray;
    zvc_result lit, shaded, clear;
    r.shadow_length = 0;
    assert(zvc_march(slab,r,&lit));
    assert(zvc_march(slab,ray,&shaded));
    assert(lit.scatter > shaded.scatter && shaded.scatter > 0);
    energy(lit,r.flux);
    energy(shaded,r.flux);
    r.shadow_length = 640;
    assert(zvc_march(slab,r,&shaded));
    assert(shaded.scatter > 0 && shaded.scatter < 1e-80);
    r.shadow_length = 0;
    zvc_field f = slab;
    f.density = 0;
    assert(zvc_march(f,r,&clear));
    assert(clear.transmittance == 1 && clear.scatter == 0);
    assert(clear.rgb[2] > clear.rgb[0] && clear.rgb[0] > 0);
    f.density = 1;
    f.extinction = 1e6;
    r.length = 1e4;
    assert(zvc_march(f,r,&lit));
    assert(lit.transmittance == 0);
    energy(lit,r.flux);
}

static void guards(void)
{
    zvc_result s;
    zvc_ray r = ray;
    assert(!zvc_march(slab,r,NULL));
    assert(isnan(zvc_phase(NAN)) && isnan(zvc_phase(1.01)));
    assert(isnan(zvc_density(slab,(zvc_vec){DBL_MAX,0,0})));
    assert(isnan(zvc_shadow(slab,r.origin,r.sun,-1,1)));
    assert(isnan(zvc_shadow(slab,r.origin,r.sun,1,0)));
    r.sun.x = NAN;
    assert(!zvc_march(slab,r,&s));
    r = ray;
    r.length = DBL_MAX;
    assert(!zvc_march(slab,r,&s));
    r = ray;
    r.steps = 513;
    assert(!zvc_march(slab,r,&s));
    zvc_field f = slab;
    f.extinction = INFINITY;
    assert(!zvc_march(f,ray,&s));
    f = slab;
    f.shape = (zvc_shape)99;
    assert(isnan(zvc_density(f,ray.origin)));
}

static uint64_t mix(uint64_t h, unsigned v)
{
    return (h ^ (uint8_t)v)*UINT64_C(1099511628211);
}

int main(void)
{
    phase_integral();
    transmission();
    lighting();
    guards();
    uint64_t h = UINT64_C(14695981039346656037);
    double last = 1;
    for (int shape = 0; shape < 3; ++shape) {
        zvc_field f = {shape,42,1,6};
        assert(zvc_density(f,ray.origin) == 0);
        assert(zvc_density(f,ray.view) == 0);
        for (int i = 0; i < 256; ++i) {
            zvc_vec p = {i/32.0-4, (i%31)/30.0, -i/13.0};
            double d = zvc_density(f,p);
            assert(d >= 0 && d <= 1 && d == zvc_density(f,p));
            h = mix(h,(unsigned)(255*d));
            h = mix(h,zvolcloud_value((unsigned)i));
        }
        zvc_result s;
        assert(zvc_march(f,ray,&s));
        energy(s,ray.flux);
        assert(s.transmittance < last && s.scatter > 0);
        last = s.transmittance;
        h = mix(h,(unsigned)(255*s.transmittance));
        h = mix(h,(unsigned)(255*s.scatter/ray.flux));
    }
    assert(h == UINT64_C(0x7d83597fdf959041));
    printf("%016" PRIx64 "\n", h);
    return 0;
}
