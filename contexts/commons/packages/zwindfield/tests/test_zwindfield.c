/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zwindfield/zwindfield.h"
#undef NDEBUG
#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

static uint64_t digest = UINT64_C(14695981039346656037);

static void record(double x)
{
    assert(isfinite(x) && fabs(x) < 1e8);
    uint64_t bits = (uint64_t)llround(x*1e7);
    for (unsigned i = 0; i < 8; ++i) {
        digest = (digest ^ (uint8_t)bits) * UINT64_C(1099511628211);
        bits >>= 8;
    }
}

static double random_unit(void)
{
    static uint32_t state = 127;
    state = state*1664525u + 1013904223u;
    return state * 0x1p-32;
}

static zw_vec field(double x, double y, double z, zw_wall wall)
{
    zw_vec v;
    assert(zw_curl((zw_vec){x,y,z},0.37,19,wall,&v));
    return v;
}

static void divergence(zw_wall wall)
{
    const double h = 3e-6;
    for (int i = 0; i < 64; ++i) {
        double x = 8*random_unit()-4;
        double y = 8*random_unit()-4;
        double z = 2*random_unit();
        double dx = field(x+h,y,z,wall).x-field(x-h,y,z,wall).x;
        double dy = field(x,y+h,z,wall).y-field(x,y-h,z,wall).y;
        double dz = field(x,y,z+h,wall).z-field(x,y,z-h,wall).z;
        assert(fabs((dx+dy+dz)/(2*h)) < 1e-8);
        zw_vec v = field(x,y,z,wall);
        record(v.x);
        record(v.y);
        record(v.z);
    }
}

static void boundary(void)
{
    zw_wall wall = {{0},{0,0,2},2};
    divergence((zw_wall){0});
    divergence(wall);
    assert(fabs(field(0.2,0.4,0,(zw_wall){0}).z) > 0.01);
    assert(field(0.2,0.4,0,wall).z == 0);
    assert(field(0.2,0.4,-1,wall).z == 0);
    assert(fabs(field(0.2,0.4,1e-4,wall).z) < 1e-10);
    double normal = field(0.2,0.4,1,(zw_wall){0}).z;
    assert(fabs(field(0.2,0.4,1,wall).z-normal/2) < 1e-14);
    double last = -1;
    for (int i = 0; i <= 100; ++i) {
        double u;
        assert(zw_log_wind(i,0.1,0.4,0.4,&u));
        assert(u > last && fabs(u-log(1+10*i)) < 1e-14);
        if (!i) assert(u == 0);
        last = u;
        record(u);
    }
}

static void vortices(void)
{
    zw_vec a = {0,0,-1e5}, b = {0,0,1e5}, p = {1,0,0}, v;
    double gamma = 2*acos(-1);
    assert(zw_filament(p,a,b,gamma,0.01,&v));
    assert(fabs(v.y-1) < 1e-3 && v.x == 0 && v.z == 0);
    record(v.y);
    assert(zw_filament((zw_vec){0},a,b,gamma,0.01,&v));
    assert(v.x == 0 && v.y == 0 && v.z == 0);
    assert(zw_filament(p,a,b,gamma,1,&p));
    assert(fabs(p.y-sqrt(0.5)) < 1e-9);
    assert(zw_filament((zw_vec){1,2,0},(zw_vec){0},(zw_vec){1e-20,0,0},1,1,&v));
    assert(v.z > 1.38e-22 && v.z < 1.39e-22);
    p = (zw_vec){1.1,2.7,3.9};
    assert(zw_filament(p,(zw_vec){0},p,1,1e-30,&v));
    assert(v.x == 0 && v.y == 0 && v.z == 0);
    assert(zw_ring((zw_vec){0},(zw_vec){0},b,2,4,0.01,1024,&v));
    assert(fabs(v.z-1) < 1e-5 && v.x == 0 && v.y == 0);
    record(v.z);
}

static void gusts(void)
{
    zw_gust g = {0};
    double input[ZW_MODES] = {1};
    assert(zw_step(&g,ZW_DRYDEN,0.5,2,1,2,input,1));
    assert(fabs(g.value-2*sqrt(1-exp(-2))) < 1e-14);
    record(g.value);
    input[0] = 0;
    double previous = g.value;
    assert(zw_step(&g,ZW_DRYDEN,0.5,2,1,2,input,1));
    assert(fabs(g.value-previous/exp(1)) < 1e-14);
    g = (zw_gust){0};
    for (int i = 0; i < ZW_MODES; ++i) {
        input[i] = 1;
        assert(zw_step(&g,ZW_VON_KARMAN,1,1,1,1,input,ZW_MODES));
        input[i] = 0;
        record(g.value);
    }
    assert(g.mode[0] > 0 && g.mode[ZW_MODES-1] == 1);
    previous = g.value;
    input[ZW_MODES-1] = NAN;
    assert(!zw_step(&g,ZW_VON_KARMAN,1,1,1,1,input,ZW_MODES));
    assert(g.value == previous);
    assert(zw_step(&g,ZW_VON_KARMAN,1,1,1,1,g.mode,ZW_MODES));
}

static void guards(void)
{
    zw_vec p = {1,2,3}, zero = {0}, v = p;
    zw_wall w = {0};
    double u = 5;
    assert(!zw_curl(p,0,0,w,NULL));
    assert(!zw_curl(p,NAN,0,w,&v));
    assert(!zw_curl((zw_vec){DBL_MAX,0,0},0,0,w,&v));
    w.width = 1;
    assert(!zw_curl(p,0,0,w,&v));
    assert(!zw_log_wind(1,1,1,1,NULL));
    assert(!zw_log_wind(1,0,1,1,&u));
    assert(!zw_log_wind(-1,1,1,1,&u));
    assert(!zw_log_wind(1,1,DBL_MAX,DBL_MIN,&u));
    assert(u == 5);
    assert(!zw_filament(p,p,p,1,1,&v));
    assert(!zw_filament(p,p,zero,1,NAN,&v));
    assert(!zw_ring(p,p,p,1,1,1,SIZE_MAX,&v));
    assert(!zw_ring(p,p,zero,1,1,1,4,&v));
    assert(v.x == 1 && v.y == 2 && v.z == 3);
}

static void gust_guards(void)
{
    zw_gust g = {0};
    double x = 0;
    assert(!zw_step(NULL,ZW_DRYDEN,1,1,1,1,&x,1));
    assert(!zw_step(&g,ZW_DRYDEN,1,1,1,1,NULL,1));
    assert(!zw_step(&g,ZW_VON_KARMAN,1,1,1,1,&x,1));
    assert(!zw_step(&g,ZW_DRYDEN,1,1,1,1,&x,SIZE_MAX));
    assert(!zw_step(&g,ZW_DRYDEN,DBL_MAX,DBL_MAX,1,1,&x,1));
}

int main(void)
{
    boundary();
    vortices();
    gusts();
    guards();
    gust_guards();
    printf("%016" PRIx64 "\n",digest);
    return 0;
}
