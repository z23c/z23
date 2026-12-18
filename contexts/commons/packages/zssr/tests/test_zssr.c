/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zssr/zssr.h"
#undef NDEBUG
#include <assert.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

typedef zssr_vec vec;
static uint64_t digest = UINT64_C(14695981039346656037);

static void record(uint64_t value)
{
    for (unsigned i = 0; i < 8; ++i) {
        digest = (digest ^ (uint8_t)value) * UINT64_C(1099511628211);
        value >>= 8;
    }
}

static double dot(vec a, vec b)
{
    return a.x*b.x + a.y*b.y + a.z*b.z;
}

static zssr_ray wall_ray(bool reversed, bool left, int row)
{
    vec view = {left ? 1 : -1,(8-row)/160.0,1};
    zssr_sample mirror = zssr_ggx(view,0,0.2,0.6);
    assert(mirror.valid);
    vec d = mirror.direction;
    double x = left ? 224.5 : 32.5;
    vec end = {x+192*d.x/d.z,8.5+192*d.y/d.z,reversed ? 0.275 : 0.725};
    return (zssr_ray){{x,8.5,reversed ? 0.875 : 0.125},end,0.001,0,2,512,false};
}

static void wall(bool reversed, bool left)
{
    enum { W = 257, H = 17 };
    double depth[W*H], data[2*W*H];
    zssr_map m = {data,2*W*H,W,H,reversed};
    size_t column = left ? 64 : 192;
    for (size_t i = 0; i < W*H; ++i) depth[i] = reversed ? 0 : 1;
    for (size_t y = 0; y < H; ++y) depth[y*W+column] = reversed ? 0.375 : 0.625;
    assert(zssr_build(m,depth,W*H));
    assert(data[zssr_size(W,H)-1] == depth[column]);
    for (int row = 2; row <= 14; ++row) {
        zssr_ray ray = wall_ray(reversed,left,row);
        zssr_result fast = zssr_trace(m,ray);
        ray.linear = true;
        zssr_result slow = zssr_trace(m,ray);
        assert(fast.hit && slow.hit && fast.steps < slow.steps);
        assert(fast.pixel == row*W+column && fast.pixel == slow.pixel);
        assert(hypot(fast.point.x-column-0.5,fast.point.y-row-0.5) < 1e-9);
        assert(fast.point.x == slow.point.x && fast.point.y == slow.point.y);
        assert(fast.confidence == 1);
        vec color = zssr_blend((vec){12,8,4},(vec){0},fast.confidence);
        assert(color.x == 12 && color.y == 8 && color.z == 4);
        record(fast.pixel);
        record(fast.steps);
    }
}

static void slab(bool reversed)
{
    double depth[8], data[15];
    for (int i = 0; i < 8; ++i) depth[i] = reversed ? 0 : 1;
    depth[3] = reversed ? 0.65 : 0.35;
    zssr_map m = {data,15,8,1,reversed};
    assert(zssr_build(m,depth,8));
    zssr_ray r = {{0,0.5,reversed ? 0.9 : 0.1},{8,0.5,reversed ? 0.1 : 0.9},
                  0.01,0,0.5,64,false};
    zssr_result thin = zssr_trace(m,r);
    assert(thin.valid && !thin.hit && thin.confidence == 0);
    r.thickness = 0.06;
    zssr_result thick = zssr_trace(m,r);
    assert(thick.hit && thick.pixel == 3 && thick.point.x == 3);
    r.thickness = 0.01;
    depth[6] = reversed ? 0.25 : 0.75;
    assert(zssr_build(m,depth,8));
    zssr_result behind = zssr_trace(m,r);
    assert(behind.hit && fabs(behind.point.x-6.5) < 1e-12);
    record(behind.pixel);
}

static double ensemble(double alpha)
{
    vec view = {0.6,0,0.8}, mean = {0};
    for (int i = 0; i < 4096; ++i) {
        zssr_sample a = zssr_ggx(view,alpha,(i/64+0.5)/64,(i%64+0.5)/64);
        assert(a.valid && a.half.z >= 0 && dot(a.half,view) > 0);
        assert(fabs(dot(a.half,a.half)-1) < 1e-12);
        assert(a.direction.z > 0 && fabs(dot(a.direction,a.direction)-1) < 1e-12);
        mean.x += a.direction.x/4096;
        mean.y += a.direction.y/4096;
        mean.z += a.direction.z/4096;
        record((uint64_t)(a.half.z*1e6));
    }
    return hypot(hypot(mean.x+0.6,mean.y),mean.z-0.8);
}

static void sampling(void)
{
    double coarse = ensemble(0.7), fine = ensemble(0.01), smooth = ensemble(1e-7);
    assert(coarse > fine && fine > smooth && smooth < 1e-8);
    zssr_sample a = zssr_ggx((vec){0,0,1},0.5,0.5,0);
    assert(fabs(a.half.x-1/sqrt(5)) < 1e-12 && fabs(a.direction.z-0.6) < 1e-12);
    a = zssr_ggx((vec){0,0,1},1,0.75,0);
    assert(fabs(a.reflected.z+0.5) < 1e-12 && a.direction.z > 0);
}

static void fallback(void)
{
    double depth[64], data[85];
    for (size_t i = 0; i < 64; ++i) depth[i] = 0.5;
    zssr_map m = {data,85,8,8,false};
    assert(zssr_build(m,depth,64));
    zssr_ray r = {{4,4,0},{8,4,1},0.01,0,2,128,false};
    assert(zssr_trace(m,r).confidence == 1);
    r.alpha = 0.5;
    assert(zssr_trace(m,r).confidence == 0.5);
    r.alpha = 0;
    for (int i = 1; i <= 32; ++i) {
        r.end.x = 8+i/8.0;
        zssr_result a = zssr_trace(m,r);
        double u = 1-i/32.0;
        assert(a.hit && fabs(a.confidence-u*u*(3-2*u)) < 1e-12);
        record((uint64_t)(a.confidence*32768));
    }
    r.end.x = 13;
    zssr_result miss = zssr_trace(m,r);
    assert(miss.valid && !miss.hit && miss.confidence == 0);
    vec probe = zssr_parallax((vec){3,1,0},(vec){1,0,0},(vec){3,0,0},(vec){2,2,2});
    assert(fabs(probe.y-1/sqrt(5)) < 1e-12 && probe.x == 2*probe.y);
    vec light = zssr_blend((vec){1,0,0},(vec){0,0,1},miss.confidence);
    assert(light.x == 0 && light.z == 1);
}

static void guards(void)
{
    double data[10] = {0}, depth[6] = {1,1,1,1,1,0.2};
    zssr_map m = {data,9,3,2,false};
    assert(zssr_size(3,2) == 9 && !zssr_size(0,1) && !zssr_size(SIZE_MAX,2));
    assert(!zssr_size(UINT32_MAX,UINT32_MAX));
    assert(!zssr_build(m,NULL,6) && !zssr_build(m,depth,5));
    assert(!zssr_build(m,data+1,6));
    assert(zssr_build(m,depth,6) && data[7] == 0.2 && data[8] == 0.2);
    depth[0] = NAN;
    assert(!zssr_build(m,depth,6) && data[0] == 1);
    depth[0] = 1;
    zssr_ray ray = {{0,0,0},{3,2,1},0,0,1,32,false};
    ray.end.x = NAN;
    assert(!zssr_trace(m,ray).valid);
    ray.end.x = 3;
    m.capacity = 8;
    assert(!zssr_trace(m,ray).valid && !zssr_build(m,depth,6));
    m.data = NULL;
    m.capacity = 9;
    assert(!zssr_trace(m,ray).valid && !zssr_build(m,depth,6));
    assert(!zssr_ggx((vec){0,0,1},NAN,0,0).valid);
    assert(!zssr_ggx((vec){0},1,0,0).valid);
}

static void compare(bool reversed)
{
    double depth[31*19], data[31*19*2];
    zssr_map m = {data,31*19*2,31,19,reversed};
    for (size_t i = 0; i < 31*19; ++i) {
        double z = i%5 ? 1 : (i*73%97+1)/100.0;
        depth[i] = reversed ? 1-z : z;
    }
    assert(zssr_build(m,depth,31*19));
    for (int i = 0; i < 2048; ++i) {
        vec start = {i%31,(i*13)%19+0.5,reversed ? 0.96 : 0.04};
        vec end = {(i*47)%67-17,(i*23)%43-12,reversed ? 0.04 : 0.96};
        zssr_ray ray = {start,end,0.025,0.2,3,512,false};
        zssr_result a = zssr_trace(m,ray);
        ray.linear = true;
        zssr_result b = zssr_trace(m,ray);
        assert(a.valid && b.valid && a.hit == b.hit);
        assert(a.pixel == b.pixel && a.confidence == b.confidence);
        record(a.pixel);
    }
}

int main(void)
{
    wall(false,false);
    wall(false,true);
    wall(true,false);
    wall(true,true);
    slab(false);
    slab(true);
    sampling();
    fallback();
    guards();
    compare(false);
    compare(true);
    printf("%016" PRIx64 "\n",digest);
    return 0;
}
