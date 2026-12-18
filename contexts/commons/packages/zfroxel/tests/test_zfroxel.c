// SPDX-License-Identifier: Apache-2.0
#include "zfroxel/zfroxel.h"
#include <assert.h>
#include <float.h>
#include <math.h>
#include <stdio.h>

static void near(double a, double b)
{
    assert(fabs(a-b) < 1e-6);
}

static void quadrature(double g)
{
    const int n = 65536;
    double r = 0, h = 0, m = 0;
    for (int i = 0; i <= n; ++i) {
        double mu = 2.0*i/n-1;
        double w = i == 0 || i == n ? 0.5 : 1;
        r += w*zfrx_rayleigh(mu);
        h += w*zfrx_hg(g, mu);
        m += w*zfrx_mie(g, -0.3, 0.8, mu);
    }
    double factor = 4*acos(-1)/n;
    assert(fabs(factor*r-1) < 1e-4);
    assert(fabs(factor*h-1) < 1e-4);
    assert(fabs(factor*m-1) < 1e-4);
}

static void atmosphere(void)
{
    zfrx_air sea, high, low;
    assert(zfrx_atmosphere(0, &sea));
    assert(zfrx_atmosphere(8000, &high));
    assert(zfrx_atmosphere(1200, &low));
    near(high.rayleigh.z/sea.rayleigh.z, exp(-1));
    near(low.mie/sea.mie, exp(-1));
    near((sea.extinction.x-sea.rayleigh.x)/sea.mie, 1/0.9);
    assert(sea.rayleigh.z > sea.rayleigh.x);
    near(zfrx_beer(0.25, 8), exp(-2));
    assert(isfinite(zfrx_hg(nextafter(1,0), 1)));
    assert(zfrx_hg(0.6, 1) > zfrx_hg(0.6, -1));
}

static void slab(size_t n, double d, double t)
{
    zfrx_grid g = {1,1,n,0.125,0.125+d};
    zfrx_cell cells[1024];
    for (size_t i = 0; i < n; ++i) {
        cells[i] = (zfrx_cell){{0.5,0.3,0.1},t};
        double f = i+0.375;
        near(zfrx_slice(g, zfrx_depth(g, f)), f);
    }
    zfrx_ray ray, ref;
    assert(zfrx_integrate(g, cells, n, 0, 0, &ray));
    assert(zfrx_uniform(cells[0], d, &ref));
    double length = t == 0.25 ? (1-exp(-t*d))/t : d;
    near(ray.transmittance, exp(-t*d));
    near(ray.inscatter.x, 0.5*length);
    near(ray.inscatter.y, 0.3*length);
    near(ray.inscatter.z, 0.1*length);
    near(ref.inscatter.x, 0.5*length);
    if (t < 1e-10) near(ray.transmittance, 1);
    zfrx_vec result;
    assert(zfrx_compose(ray, (zfrx_vec){2,3,4}, &result));
    near(result.z, 4*exp(-t*d)+0.1*length);
}

static double shadow(void *context, size_t light, zfrx_vec p)
{
    assert(light == 0 && p.z > 0);
    return *(double *)context;
}

static void shafts(void)
{
    zfrx_grid g = {3,1,8,1,10};
    zfrx_light light = {ZFRX_SPOT, {0,0,0}, {0,0,1}, {100,80,40}, 0.95};
    double visibility = 1;
    zfrx_scene s = {.density=0.2, .scale_height=10, .albedo=1, .lights=&light,
                    .light_count=1, .visibility=shadow, .context=&visibility};
    zfrx_cell c[24], prev[24];
    zfrx_history h = {0};
    zfrx_ray inside, outside;
    assert(zfrx_inject(g,s,h,c,24));
    assert(zfrx_integrate(g,c,24,1,0,&inside));
    assert(zfrx_integrate(g,c,24,2,0,&outside));
    assert(inside.inscatter.x > outside.inscatter.x && outside.inscatter.x == 0);
    uint64_t a, b;
    assert(zfrx_inject(g,s,h,prev,24));
    assert(zfrx_digest(c,24,&a) && zfrx_digest(prev,24,&b) && a == b);
    visibility = 0;
    assert(zfrx_inject(g,s,h,c,24) && c[1].source.x == 0);
    assert(zfrx_digest(c,24,&b) && b != a);
    visibility = NAN;
    assert(!zfrx_inject(g,s,h,c,24));
    visibility = 1;
    light.kind = ZFRX_POINT;
    assert(zfrx_inject(g,s,h,c,24) && c[2].source.x > 0);
    light.kind = ZFRX_SUN;
    assert(zfrx_inject(g,s,h,c,24));
    near(c[2].source.x, 20/(4*acos(-1)));
    light.kind = ZFRX_POINT;
    light.position.z = 2e154;
    light.intensity.x = 1e308;
    assert(zfrx_inject(g,s,h,c,24));
    near(c[2].source.x, 0.05/(4*acos(-1)));
}

static void history(void)
{
    zfrx_grid g = {1,3,1,1,3};
    zfrx_box box = {{-1,-0.1,1},{1,0.1,3},2};
    zfrx_scene s = {.density=1,.scale_height=1,.boxes=&box,.box_count=1};
    zfrx_cell prev[3], out[3];
    assert(zfrx_inject(g,s,(zfrx_history){0},prev,3));
    assert(prev[0].extinction == 1 && prev[1].extinction == 3 && prev[2].extinction < 1);
    size_t map[] = {1,0,SIZE_MAX};
    zfrx_history h = {prev,map,0.25,0.5};
    assert(zfrx_inject(g,s,h,out,3));
    near(out[0].extinction,1.125);
    near(out[1].extinction,2.875);
    near(out[2].extinction,prev[2].extinction);
    assert(!zfrx_inject(g,s,h,prev,3));
    map[1] = 3;
    assert(!zfrx_inject(g,s,h,out,3));
}

static void extreme_history(void)
{
    zfrx_grid g = {1,1,1,1,2};
    zfrx_scene s = {.density=0x1.8p971, .scale_height=1};
    zfrx_cell prev = {{0,0,0},DBL_MAX}, out;
    zfrx_history h = {&prev,NULL,1,DBL_MAX};
    assert(zfrx_inject(g,s,h,&out,1));
    assert(out.extinction == DBL_MAX);
}

static void layered(void)
{
    zfrx_grid g = {1,1,2,1,4};
    zfrx_cell c[] = {{{1,2,3},4}, {{0,1,0},0}};
    uint64_t hash;
    assert(zfrx_digest(c,1,&hash) && hash == UINT64_C(0x93b2be02cd2882a0));
    zfrx_ray ray;
    assert(zfrx_integrate(g,c,2,0,0,&ray));
    near(ray.inscatter.y, 0.5*(1-exp(-4))+2*exp(-4));
    near(ray.transmittance, exp(-4));
}

static void invalid(void)
{
    zfrx_grid g = {1,1,1,1,2};
    zfrx_cell c = {{0,0,0},-1};
    zfrx_ray ray;
    assert(!zfrx_integrate(g,&c,1,0,0,&ray));
    c.extinction = INFINITY;
    assert(!zfrx_uniform(c,1,&ray));
    c.extinction = 0;
    assert(!zfrx_integrate(g,&c,1,0,0,(zfrx_ray *)(void *)&c));
    assert(!zfrx_digest(&c,1,(uint64_t *)(void *)&c));
    assert(isnan(zfrx_hg(-1,0)) && isnan(zfrx_hg(1,0)));
    assert(isnan(zfrx_rayleigh(NAN)) && isnan(zfrx_mie(0,0,2,1)));
    assert(isnan(zfrx_beer(-1,2)) && isnan(zfrx_beer(1,INFINITY)));
    assert(isnan(zfrx_depth(g,NAN)) && isnan(zfrx_slice(g,INFINITY)));
    g.near_m = 0;
    assert(isnan(zfrx_depth(g,0)));
    g.near_m = 2;
    assert(isnan(zfrx_depth(g,1)));
    g.nx = SIZE_MAX;
    g.near_m = 1;
    assert(!zfrx_integrate(g,&c,1,0,0,&ray));
}

int main(void)
{
    quadrature(-0.5);
    quadrature(0);
    quadrature(0.6);
    quadrature(0.85);
    atmosphere();
    for (size_t n = 1; n <= 1024; n *= 4) {
        slab(n,0.007,0.25);
        slab(n,37,0.25);
        slab(n,1000,0.25);
        slab(n,17,0);
        slab(n,17,1e-12);
        slab(n,1.4,DBL_TRUE_MIN);
    }
    shafts();
    history();
    extreme_history();
    layered();
    invalid();
    puts("zfroxel qualification passed");
    return 0;
}
