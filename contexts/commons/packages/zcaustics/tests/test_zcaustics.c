/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zcaustics/zcaustics.h"
#undef NDEBUG
#include <assert.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

enum { N = 2048, W = 65, AREA = W*W };
static zc_grid grid;
static zc_pixel pixels[AREA];
static zc_hit hits[N];
static uint64_t digest = UINT64_C(14695981039346656037);

static void mix(double value)
{
    digest ^= (uint64_t)llround(value*1e6);
    digest *= UINT64_C(1099511628211);
}

static void dispersion(void)
{
    const double reference[] = {1.5168, 1.7847, 2.417, 1.333};
    for (int m = 0; m <= ZC_WATER; ++m) {
        assert(fabs(zc_index(m, 587.6)-reference[m]) < .001);
        for (int nm = 380; nm < 780; ++nm)
            assert(zc_index(m, nm) > zc_index(m, nm+1));
    }
    assert(isnan(zc_index(ZC_CROWN_GLASS, 379)));
    assert(isnan(zc_index(ZC_CROWN_GLASS, 781)));
    assert(isnan(zc_index(ZC_WATER, NAN)));
    assert(isnan(zc_index(99, 500)));
}

static void optics(void)
{
    zc_vec n = {0,0,1};
    zc_split s;
    assert(zc_snell(n,n,1,1.5,&s));
    assert(fabs(s.r-.04) < 1e-14 && s.t+s.r == 1);
    assert(zc_snell((zc_vec){3,0,4},n,1,1.5,&s));
    assert(fabs(s.transmitted.x-.4) < 1e-14);
    assert(fabs(s.transmitted.z-sqrt(.84)) < 1e-14);
    assert(fabs(s.r-.04389473600344824) < 1e-13);
    assert(zc_snell((zc_vec){4,0,3},n,1.5,1,&s));
    assert(s.tir && s.t == 0 && s.r == 1 && s.reflected.z == -.6);
    assert(!zc_snell(n,n,1,1,NULL));
    assert(!zc_snell((zc_vec){0},n,1,1,&s));
    assert(!zc_snell(n,n,NAN,1,&s));
}

static double measure(zc_image image, double expected)
{
    assert(zc_render(&image,hits,N,&grid,pixels,AREA));
    double sum = 0, peak = 0;
    for (int i = 0; i < AREA; ++i) {
        zc_pixel p = pixels[i];
        assert(isfinite(p.r+p.g+p.b) && p.irradiance >= 0);
        mix(p.irradiance);
        mix(p.r);
        mix(p.g);
        mix(p.b);
        sum += p.irradiance;
        peak = fmax(peak, p.irradiance);
    }
    double pitch = 2*image.half_width/W;
    assert(fabs(sum*pitch*pitch-expected) < 1e-9);
    return peak;
}

static double transmitted(void)
{
    double sum = 0;
    for (size_t i = 0; i < N; ++i) sum += hits[i].flux;
    return sum;
}

static void focus(void)
{
    double n = zc_index(ZC_CROWN_GLASS, 587.6), radius = 10;
    double f = radius/(n-1), t = 4*n/((1+n)*(1+n));
    zc_scene s = {ZC_CROWN_GLASS,ZC_FLAT,.1,f,0,587.6,587.6,1};
    zc_image im = {.11,W,12,ZC_EPANECHNIKOV};
    assert(zc_emit(&s,N,hits,N));
    double flat = measure(im,t);
    s.surface = ZC_LENS;
    s.shape = radius;
    assert(zc_emit(&s,N,hits,N));
    for (size_t i = 0; i < N; ++i)
        assert(hypot(hits[i].x,hits[i].y) < 2e-5);
    assert(fabs(transmitted()-t*t) < 1e-8);
    double peak = measure(im,transmitted());
    assert(peak > 5*flat && peak == pixels[AREA/2].irradiance);
    s.distance *= .8;
    assert(zc_emit(&s,N,hits,N));
    assert(peak > 5*measure(im,transmitted()));
}

static void prism(void)
{
    zc_scene s = {ZC_FLINT_GLASS,ZC_PRISM,.001,1,.4,380,780,1};
    assert(zc_emit(&s,N,hits,N));
    double blue = -1, green_lo = 1, green_hi = -1, red = 1;
    for (size_t i = 0; i < N; ++i) {
        zc_hit h = hits[i];
        assert(h.flux > 0);
        mix(h.x);
        if (h.nm < 460) blue = fmax(blue,h.x);
        if (h.nm > 630) red = fmin(red,h.x);
        if (h.nm > 510 && h.nm < 550) {
            green_lo = fmin(green_lo,h.x);
            green_hi = fmax(green_hi,h.x);
        }
    }
    assert(blue < green_lo && green_lo <= green_hi && green_hi < red);
    assert(blue > -1 && red < 1);
    measure((zc_image){.6,W,8,ZC_CONE},transmitted());
}

static void waves(void)
{
    zc_scene s = {ZC_WATER,ZC_WAVE,1,2,.15,380,780,1};
    assert(zc_emit(&s,N,hits,N));
    double energy = transmitted();
    assert(energy > .95 && energy < 1);
    zc_image im = {1.5,W,16,ZC_CONE};
    measure(im,energy);
    im.filter = ZC_EPANECHNIKOV;
    measure(im,energy);
}

static void density(void)
{
    zc_image im = {2.5,5,1,ZC_EPANECHNIKOV};
    hits[0] = (zc_hit){0,0,450,1};
    hits[1] = (zc_hit){2,0,650,1};
    hits[2] = (zc_hit){-2.5,-2.5,550,1};
    assert(zc_render(&im,hits,3,&grid,pixels,AREA));
    assert(fabs(pixels[12].irradiance-1./6) < 1e-14);
    assert(pixels[12].b > pixels[12].r && pixels[14].r > pixels[14].b);
    double sum = 0;
    for (int i = 0; i < 25; ++i) sum += pixels[i].irradiance;
    assert(fabs(sum-3) < 1e-12);
    im.k = 2;
    assert(zc_render(&im,hits,3,&grid,pixels,AREA));
    assert(pixels[12].irradiance < 1./6);
}

static void guards(void)
{
    zc_scene s = {ZC_WATER,ZC_FLAT,1,1,0,500,500,1};
    assert(!zc_emit(NULL,N,hits,N));
    assert(!zc_emit(&s,N,NULL,N));
    assert(!zc_emit(&s,N,hits,N-1));
    assert(!zc_emit(&s,SIZE_MAX,hits,SIZE_MAX));
    assert(!zc_emit(&s,1,(void *)&s,1));
    s.power = NAN;
    assert(!zc_emit(&s,N,hits,N));
    zc_image im = {1,W,2,ZC_CONE};
    hits[0] = (zc_hit){0,0,500,1};
    assert(!zc_render(NULL,hits,1,&grid,pixels,AREA));
    assert(!zc_render(&im,hits,1,&grid,pixels,AREA-1));
    assert(!zc_render(&im,hits,1,&grid,(void *)hits,AREA));
    assert(!zc_render(&im,hits,1,(void *)pixels,pixels,AREA));
    hits[0].x = NAN;
    assert(!zc_render(&im,hits,1,&grid,pixels,AREA));
    hits[0].x = 0;
    im.side = SIZE_MAX;
    assert(!zc_render(&im,hits,1,&grid,pixels,SIZE_MAX));
}

int main(void)
{
    dispersion();
    optics();
    focus();
    prism();
    waves();
    density();
    guards();
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
