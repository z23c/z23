// SPDX-License-Identifier: Apache-2.0
#include "zprobe/zprobe.h"
#include <assert.h>
#include <limits.h>
#include <math.h>
#include <stdio.h>

static const zprb_vec zero = {0}, up = {0,0,1}, white = {1,1,1};

static zprb_vec sphere(int i)
{
    double z = 1 - (2*i+1)/1000.0;
    double a = 2.399963229728653*i, r = sqrt(1-z*z);
    return (zprb_vec){r*cos(a),r*sin(a),z};
}

static double roundtrip(zprb_vec v)
{
    zprb_uv uv;
    zprb_vec d;
    assert(zprb_oct_encode(v,&uv));
    assert(fabs(uv.u) <= 1 && fabs(uv.v) <= 1);
    assert(zprb_oct_decode(uv,&d));
    assert(fabs(d.x*d.x+d.y*d.y+d.z*d.z-1) < 1e-12);
    double angle = 2*asin(hypot(hypot(v.x-d.x,v.y-d.y),v.z-d.z)/2);
    assert(angle < 1e-6);
    return angle;
}

static void mapping(void)
{
    double worst = 0;
    for (int i = 0; i < 1000; ++i)
        worst = fmax(worst,roundtrip(sphere(i)));
    for (int i = 0; i < 32; ++i)
        roundtrip((zprb_vec){cos(i),sin(i),0});
    roundtrip(up);
    roundtrip((zprb_vec){0,0,-1});
    roundtrip((zprb_vec){-1,0,0});
    zprb_uv uv;
    assert(zprb_oct_encode((zprb_vec){0.6,0,0.8},&uv));
    assert(fabs(uv.u-sqrt(0.2)) < 1e-12 && uv.v == 0);
    printf("1000 directions, max angular error %.3g rad\n",worst);
}

static void furnace(void)
{
    zprb_probe p;
    zprb_grid g;
    zprb_ray rays[1000];
    assert(zprb_grid_init(&g,&p,1,1,1,1,zero,1));
    for (int i = 0; i < 1000; ++i)
        rays[i] = (zprb_ray){sphere(i),white,2,false};
    assert(zprb_integrate(&p,rays,1000,0.25));
    double worst = 0;
    for (int i = 0; i < 1000; ++i) {
        zprb_vec c;
        assert(zprb_sample(&g,zero,sphere(i),up,0.01,0.02,&c));
        worst = fmax(worst,fmax(fabs(c.x-1),fmax(fabs(c.y-1),fabs(c.z-1))));
    }
    assert(worst < 0.02);
    printf("1000 furnace normals, max error %.3g\n",worst);
    for (int i = 0; i < 1000; ++i) {
        rays[i].radiance = zero;
        rays[i].distance = 4;
    }
    assert(zprb_integrate(&p,rays,1000,0.25));
    assert(p.irradiance[1][2].x == 0.75);
    assert(p.depth[1][2].mean == 2.5 && p.depth[1][2].second == 7);
    assert(zprb_visibility((zprb_moments){2,5},4) == 0.2);
    assert(zprb_visibility((zprb_moments){2,4},2) == 1);
    assert(zprb_visibility((zprb_moments){2,4},3) == 0);
}

static void wall(void)
{
    zprb_probe p[2];
    zprb_grid g;
    zprb_ray rays[1000];
    assert(zprb_grid_init(&g,p,2,2,1,1,(zprb_vec){-1,0,0},2));
    for (int k = 0; k < 2; ++k) {
        for (int i = 0; i < 1000; ++i) {
            zprb_vec d = sphere(i);
            double toward = k ? -d.x : d.x;
            double hit = toward > 0 ? fmin(10,1/toward) : 10;
            rays[i] = (zprb_ray){d,k ? white : zero,hit,false};
        }
        assert(zprb_integrate(&p[k],rays,1000,1));
    }
    zprb_vec c, pos = {-0.25,0,0};
    double naive = (pos.x+1)/2;
    assert(zprb_sample(&g,pos,up,up,0,0,&c));
    printf("wall naive %.6f filtered %.6f suppression %.3f%%\n",
           naive,c.x,100*(1-c.x/naive));
    assert(c.x >= 0 && c.x <= 0.05*naive);
    pos.x = 0.25;
    assert(zprb_sample(&g,pos,up,up,0,0,&c) && c.x > 0.95);
    for (int i = 0; i < 2; ++i)
        assert(zprb_integrate(&p[i],&(zprb_ray){up,white,0.1,false},1,1));
    assert(zprb_sample(&g,pos,up,up,0,0,&c) && c.x == 0);
}

static void eight_corners(void)
{
    zprb_grid g;
    zprb_probe p[8];
    assert(zprb_grid_init(&g,p,8,2,2,2,zero,1));
    for (int i = 0; i < 8; ++i) {
        zprb_vec rgb = {i&1, (i>>1)&1, (i>>2)&1};
        zprb_ray ray = {up,rgb,4,false};
        assert(zprb_integrate(&p[i],&ray,1,1));
    }
    // At the center, all eight cage factors match and dot = +/-1/sqrt(3).
    zprb_vec c, center = {0.5,0.5,0.5};
    assert(zprb_sample(&g,center,up,up,0,0,&c));
    assert(fabs(c.x-0.5) < 1e-12 && fabs(c.y-0.5) < 1e-12);
    assert(fabs(c.z-(0.5+sqrt(3)/4)) < 1e-12);
    assert(zprb_sample(&g,center,up,(zprb_vec){1,0,0},0.25,0.125,&c));
    assert(fabs(c.x-0.625) < 1e-12 && c.z > 0.96);
}

static void scroll(void)
{
    zprb_grid g;
    zprb_probe p[12];
    assert(zprb_grid_init(&g,p,12,3,2,2,zero,2));
    for (int i = 0; i < 12; ++i)
        p[i].valid = true;
    size_t old = zprb_grid_index(&g,1,0,1);
    assert(zprb_grid_scroll(&g,1,-1,0));
    assert(g.origin.x == 2 && g.origin.y == -2);
    assert(zprb_grid_index(&g,0,1,1) == old && p[old].valid);
    for (int i = 0; i < 12; ++i)
        assert(p[i].valid == (i%3 != 0 && i%6 < 3));
    assert(zprb_grid_scroll(&g,0,0,INT_MIN));
    for (int i = 0; i < 12; ++i)
        assert(!p[i].valid);
    zprb_ray rays[4];
    for (int i = 0; i < 4; ++i)
        rays[i] = (zprb_ray){up,white,0.1,i == 0};
    p[0].valid = true;
    assert(!zprb_relocate(p,rays,4,1) && p[0].valid);
    rays[1].backface = true;
    rays[1].distance = 0.05;
    assert(zprb_relocate(p,rays,4,1));
    assert(!p[0].valid && fabs(p[0].offset.z-0.06) < 1e-12);
}

static void invalid(void)
{
    zprb_grid g;
    zprb_probe p;
    zprb_vec c;
    zprb_uv uv;
    zprb_ray r = {up,white,2,false};
    assert(!zprb_grid_init(&g,&p,1,1,1,1,zero,0));
    assert(!zprb_grid_init(&g,&p,1,2,1,1,zero,1));
    assert(zprb_grid_init(&g,&p,1,1,1,1,zero,1));
    assert(zprb_integrate(&p,&r,1,1));
    uint64_t digest = zprb_digest(&g);
    assert(digest == UINT64_C(0x208c92a85ef30fd8));
    assert(!zprb_integrate(&p,&r,1,0));
    assert(!zprb_integrate(&p,&r,1,1.1));
    double bad[] = {NAN,INFINITY,-INFINITY};
    for (int i = 0; i < 3; ++i) {
        zprb_vec v = {bad[i],0,1};
        assert(!zprb_oct_encode(v,&uv));
        assert(!zprb_oct_decode((zprb_uv){0,bad[i]},&c));
        assert(!zprb_sample(&g,v,up,up,0,0,&c));
        assert(!zprb_sample(&g,zero,v,up,0,0,&c));
        assert(!zprb_integrate(&p,&r,1,bad[i]));
        zprb_ray broken = {up,v,2,false};
        assert(!zprb_integrate(&p,&broken,1,1));
    }
    assert(zprb_digest(&g) == digest);
    p.depth[0][0].second += 1;
    assert(zprb_digest(&g) != digest);
}

int main(void)
{
    mapping();
    furnace();
    wall();
    eight_corners();
    scroll();
    invalid();
    return 0;
}
