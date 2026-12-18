/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zgiprobe/zgiprobe.h"
#undef NDEBUG
#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

static zgi_grid g;
static zgi_brick pool[585];
static const zgi_vec center = {8,8,8}, up = {0,0,1}, zero = {0};
static const zgi_rgba lamp = {8,4,2,1};
static uint64_t digest = UINT64_C(14695981039346656037);

static void record(zgi_result r)
{
    assert(r.valid && r.light.a >= 0 && r.light.a <= 1 && r.ao >= 0 && r.ao <= 1);
    double v[] = {r.light.r,r.light.g,r.light.b,r.light.a,r.ao};
    for (unsigned i = 0; i < 5; ++i) {
        assert(v[i] >= 0 && v[i] <= 16);
        uint64_t q = (uint64_t)(v[i]*1e8+0.5);
        for (unsigned j = 0; j < 8; ++j) {
            digest = (digest ^ (uint8_t)q)*UINT64_C(1099511628211);
            q >>= 8;
        }
    }
}

static bool edge(unsigned x) { return x==0 || x==15; }

static void box(bool solid)
{
    assert(zgi_init(&g,pool,585,4,1));
    for (unsigned x = 0; x < 16; ++x)
        for (unsigned y = 0; y < 16; ++y)
            for (unsigned z = 0; z < 16; ++z)
                if (solid || edge(x) || edge(y) || edge(z))
                    assert(zgi_set(&g,x,y,z,lamp));
    assert(zgi_build(&g));
    zgi_result r = zgi_diffuse(&g,center,(zgi_vec){1,2,3},32);
    assert(fabs(r.light.r-8)<1e-4 && fabs(r.light.g-4)<1e-4);
    assert(fabs(r.light.b-2)<1e-4 && fabs(r.light.a-1)<1e-12);
    if (solid) assert(g.used == 585 && fabs(r.ao-1)<1e-12);
    else assert(g.used < 585 && r.ao > 0 && r.ao < 1);
    record(r);
}

static void wall(unsigned layer)
{
    assert(zgi_init(&g,pool,585,4,1));
    for (unsigned x = 0; x < 16; ++x)
        for (unsigned y = 0; y < 16; ++y) {
            assert(zgi_set(&g,x,y,layer,(zgi_rgba){0,0,0,1}));
            assert(zgi_set(&g,x,y,layer+1,lamp));
        }
    assert(zgi_build(&g));
    zgi_vec start = {8,8,0.5}, back = {8,8,15.5}, down = {0,0,-1};
    zgi_result dark = zgi_trace(&g,start,up,1.4,20);
    assert(dark.light.r == 0 && dark.light.g == 0 && dark.light.b == 0);
    assert(dark.light.a == 1 && dark.ao > 0);
    zgi_result lit = zgi_specular(&g,back,down,down,0.08,20);
    assert(lit.light.r == 8 && lit.light.a == 1);
    assert(zgi_sample(&g,center,up,4).light.r == 0);
    assert(zgi_sample(&g,center,down,4).light.r == 8);
    record(dark);
    record(lit);
}

static void glossy(void)
{
    assert(zgi_init(&g,pool,585,4,1));
    for (unsigned x = 7; x <= 8; ++x)
        for (unsigned y = 7; y <= 8; ++y) assert(zgi_set(&g,x,y,14,lamp));
    assert(zgi_build(&g));
    zgi_result a = zgi_diffuse(&g,center,up,20);
    zgi_result b = zgi_specular(&g,center,up,up,0.05,20);
    assert(b.light.r == 8 && b.light.r > a.light.r && a.light.r > 0);
    record(a);
    record(b);
}

static void mip(void)
{
    for (unsigned i = 0; i < 3; ++i) {
        zgi_vec d = {i==0,i==1,i==2}, reverse = {-d.x,-d.y,-d.z};
        assert(zgi_init(&g,pool,1,1,2));
        assert(zgi_set(&g,0,0,0,(zgi_rgba){2,0,0,0.5}));
        assert(zgi_set(&g,i==0,i==1,i==2,(zgi_rgba){0,4,0,1}));
        assert(zgi_build(&g));
        zgi_result a = zgi_sample(&g,zero,d,99);
        zgi_result b = zgi_sample(&g,zero,reverse,1);
        assert(a.light.r==0.25 && a.light.g==0.5 && a.light.a==0.25);
        assert(b.light.r==0 && b.light.g==1 && b.light.a==0.25);
        zgi_result mid = zgi_sample(&g,(zgi_vec){2,2,2},d,0.5);
        assert(mid.light.r==0.1875 && mid.light.g==0.5 && mid.light.a==0.21875);
        assert(zgi_sample(&g,(zgi_vec){-DBL_MAX,0,0},d,-1).light.r==1);
        assert(zgi_sample(&g,(zgi_vec){DBL_MAX,4,4},d,0).light.a==0);
        record(mid);
    }
}

static void guards(void)
{
    union { zgi_grid grid; zgi_brick brick; } alias;
    assert(!zgi_init(&alias.grid,&alias.brick,1,1,1));
    assert(!zgi_init(NULL,pool,1,1,1));
    assert(!zgi_init(&g,NULL,1,1,1));
    assert(!zgi_init(&g,pool,0,1,1));
    assert(!zgi_init(&g,pool,SIZE_MAX,1,1));
    assert(!zgi_init(&g,pool,32,32,1));
    assert(!zgi_init(&g,pool,1,1,DBL_MAX));
    assert(!zgi_init(&g,pool,1,1,NAN));
    assert(!zgi_init(&g,pool,1,1,0));
    assert(!zgi_build(NULL));
    assert(!zgi_set(NULL,0,0,0,lamp));
    assert(zgi_init(&g,pool,4,4,1));
    assert(!zgi_sample(&g,center,up,0).valid);
    assert(zgi_build(&g));
    zgi_result empty = zgi_trace(&g,center,up,0,DBL_MAX);
    assert(empty.light.a==0 && empty.light.r==0 && empty.ao==0);
    record(empty);
    assert(!zgi_set(&g,16,0,0,lamp));
    assert(!zgi_set(&g,0,0,0,(zgi_rgba){NAN,0,0,1}));
    assert(!zgi_set(&g,0,0,0,(zgi_rgba){DBL_MAX,0,0,1}));
    assert(!zgi_set(&g,0,0,0,(zgi_rgba){0,0,0,2}));
    assert(!zgi_diffuse(&g,center,zero,10).valid);
    assert(!zgi_specular(&g,center,up,zero,0.1,10).valid);
    assert(!zgi_trace(NULL,center,up,0,10).valid);
    assert(!zgi_trace(&g,(zgi_vec){16,0,0},up,0,10).valid);
    assert(!zgi_trace(&g,center,up,NAN,10).valid);
    assert(!zgi_trace(&g,center,up,0,INFINITY).valid);
    assert(!zgi_sample(&g,center,up,NAN).valid);
    assert(!zgi_sample(&g,center,(zgi_vec){1,NAN,0},0).valid);
    assert(zgi_set(&g,0,0,0,lamp) && !g.ready);
    assert(zgi_build(&g));
    assert(!zgi_set(&g,8,0,0,lamp) && g.used==4 && g.ready);
    assert(zgi_sample(&g,zero,up,0).light.r==8);
}

static void translucent(void)
{
    assert(zgi_init(&g,pool,1,1,2));
    assert(zgi_set(&g,0,0,0,(zgi_rgba){4,2,0,0.5}));
    assert(zgi_set(&g,0,0,1,(zgi_rgba){4,2,0,0.5}));
    assert(zgi_build(&g));
    zgi_result r = zgi_trace(&g,zero,up,0,2.5);
    assert(r.light.r==3 && r.light.g==1.5 && r.light.a==0.75);
    assert(fabs(r.ao-(0.5*0.6+0.25*0.2)) < 1e-14);
    record(r);
}

int main(void)
{
    guards();
    mip();
    box(false);
    box(true);
    wall(6);
    wall(9);
    glossy();
    translucent();
    assert(digest == UINT64_C(0x080e20aec4a5be52));
    printf("%016" PRIx64 "\n",digest);
    return 0;
}
