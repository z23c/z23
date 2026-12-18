/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zrigidccd/zrigidccd.h"
#include <inttypes.h>
#include <stdio.h>
#undef NDEBUG
#include <assert.h>
#include <float.h>
#include <math.h>
#include <string.h>

typedef zrigidccd_vec Vec;
typedef zrigidccd_body Body;
typedef zrigidccd_result Result;

static const Body ball = {.kind=ZRIGIDCCD_SPHERE, .rotation.w=3,
                          .velocity.x=10, .radius=0.1};
static const Body wall = {.kind=ZRIGIDCCD_OBB, .rotation.w=1,
                          .position.x=5, .half={0.001,2,3}};

static uint64_t linear(void)
{
    Result r, repeat;
    assert(zrigidccd_distance(&ball,&wall,0,&r)==ZRIGIDCCD_SEPARATED);
    assert(fabs(r.distance-4.899)<1e-12);
    assert(fabs(r.a.x-0.1)<1e-12 && fabs(r.b.x-4.999)<1e-12);
    assert(zrigidccd_sweep(&ball,&wall,1,0,&r)==ZRIGIDCCD_HIT);
    assert(fabs(r.time-0.4899)<1e-6 && r.normal.x>0.999999);
    assert(fabs(r.point.x-4.999)<1e-9 && r.iterations>=2);
    assert(zrigidccd_sweep(&ball,&wall,1,0,&repeat)==ZRIGIDCCD_HIT);
    uint64_t h = zrigidccd_digest(&r);
    assert(h && h==zrigidccd_digest(&repeat));
    repeat.time += 0.1;
    assert(h!=zrigidccd_digest(&repeat));
    assert(zrigidccd_sweep(&wall,&ball,1,0.01,&repeat)==ZRIGIDCCD_HIT);
    assert(fabs(repeat.time-0.4889)<1e-9 && repeat.normal.x<0);
    return h;
}

static uint64_t spinning(void)
{
    Body rod = {.kind=ZRIGIDCCD_CAPSULE, .rotation.w=1,
                .radius=0.1, .half_length=4};
    Body box = {.kind=ZRIGIDCCD_OBB, .rotation.w=1,
                .position.y=3, .half={5,0.2,1}};
    Result r;
    assert(zrigidccd_sweep(&rod,&box,1,0,&r)==ZRIGIDCCD_MISS);
    rod.omega.z = 20;
    assert(zrigidccd_sweep(&rod,&box,1,0,&r)==ZRIGIDCCD_HIT);
    assert(fabs(r.time-asin(2.7/4)/20)<1e-5);
    assert(fabs(r.point.y-2.8)<1e-9 && r.normal.y>0.999999);
    uint64_t digest = zrigidccd_digest(&r);
    rod.omega.z = 400;
    assert(zrigidccd_sweep(&rod,&box,0.5,0,&r)==ZRIGIDCCD_HIT);
    assert(fabs(r.time-asin(2.7/4)/400)<1e-10);
    assert(fabs(r.point.y-2.8)<1e-9 && r.normal.y>0.999999);
    return digest;
}

static void paths(void)
{
    Body a = ball, b = wall;
    Result r;
    assert(zrigidccd_sweep(&a,&b,0,0,&r)==ZRIGIDCCD_MISS);
    a.velocity.x = -10;
    assert(zrigidccd_sweep(&a,&b,1,0,&r)==ZRIGIDCCD_MISS);
    a.position.y = 2.10001;
    a.velocity.x = 10;
    assert(zrigidccd_sweep(&a,&b,1,0,&r)==ZRIGIDCCD_MISS);
    a.position = b.position;
    assert(zrigidccd_sweep(&a,&b,0,0,&r)==ZRIGIDCCD_INITIAL_OVERLAP);
    assert(r.time==0 && r.iterations==1);
    b.rotation = (zrigidccd_quat){0,0,2,2};
    assert(zrigidccd_distance(&ball,&b,0,&r)==ZRIGIDCCD_SEPARATED);
    assert(fabs(r.distance-2.9)<1e-10);
}

static void rotated(void)
{
    Body rod = {.kind=ZRIGIDCCD_CAPSULE, .rotation={0,0,1,1},
                .radius=0.1, .half_length=4, .omega.x=20};
    Body box = {.kind=ZRIGIDCCD_OBB, .rotation.w=1,
                .position.z=3, .half={1,5,0.2}};
    Result r;
    assert(zrigidccd_sweep(&rod,&box,1,0,&r)==ZRIGIDCCD_HIT);
    assert(fabs(r.time-asin(2.7/4)/20)<1e-5);
    assert(r.normal.z>0.999999);
    Body cube = {.kind=ZRIGIDCCD_OBB, .rotation.w=1,
                 .velocity.x=10, .half={0.25,0.25,0.25}};
    assert(zrigidccd_sweep(&cube,&wall,1,0,&r)==ZRIGIDCCD_HIT);
    assert(fabs(r.time-0.4749)<1e-9 && r.normal.x>0.99999);
}

static void scales(void)
{
    Body a = ball, b = ball;
    Result r;
    a.omega.z = b.omega.z = 128;
    b.velocity.x = 9;
    b.position.x = 1.2;
    assert(zrigidccd_sweep(&a,&b,2,0,&r)==ZRIGIDCCD_HIT);
    assert(fabs(r.time-1)<1e-10);
    a.position.x = b.position.x = 1e30;
    assert(zrigidccd_distance(&a,&b,1,&r)==ZRIGIDCCD_SEPARATED);
    assert(fabs(r.distance-0.8)<1e-10);
    a.radius = 1e-200;
    assert(zrigidccd_distance(&a,&b,1,&r)==ZRIGIDCCD_INVALID);
}

static void hull(void)
{
    Vec points[8] = {{0,-2,-2},{0,2,-2},{0,0,2},{1,0,0}};
    Body h = {.kind=ZRIGIDCCD_HULL, .position.x=4, .rotation.w=1,
              .vertices=points, .capacity=8, .count=4};
    Result r;
    assert(zrigidccd_sweep(&ball,&h,1,0,&r)==ZRIGIDCCD_HIT);
    assert(fabs(r.time-0.39)<1e-10);
    assert(zrigidccd_distance(&ball,&h,0,(Result *)(void *)points)==ZRIGIDCCD_INVALID);
    h.capacity = ZRIGIDCCD_MAX_VERTICES+1;
    assert(zrigidccd_sweep(&ball,&h,1,0,&r)==ZRIGIDCCD_INVALID);
    h.capacity = 3;
    assert(zrigidccd_sweep(&ball,&h,1,0,&r)==ZRIGIDCCD_INVALID);
    h.count = 0;
    assert(zrigidccd_distance(&h,&ball,0,&r)==ZRIGIDCCD_INVALID);
    h.count = 1;
    points[0].z = NAN;
    assert(zrigidccd_distance(&h,&ball,0,&r)==ZRIGIDCCD_INVALID);
    h.vertices = NULL;
    assert(zrigidccd_distance(&h,&ball,0,&r)==ZRIGIDCCD_INVALID);
}

static void angular_bounds(void)
{
    Body a = ball, b = ball;
    Result r;
    b.position.x = DBL_TRUE_MIN;
    assert(zrigidccd_distance(&a,&b,0,&r)==ZRIGIDCCD_HIT);
    assert(r.normal.x==1 && r.normal.y==0 && r.normal.z==0);
    b.position.y = DBL_TRUE_MIN;
    assert(zrigidccd_distance(&a,&b,0,&r)==ZRIGIDCCD_HIT);
    assert(fabs(r.normal.x-sqrt(0.5))<1e-15 && r.normal.y==r.normal.x && r.normal.z==0);

    unsigned char before[sizeof r];
    memcpy(before,&r,sizeof r);
    a.omega.z = nextafter(128.0,INFINITY);
    assert(zrigidccd_sweep(&a,&wall,2,0,&r)==ZRIGIDCCD_INVALID);
    assert(memcmp(before,&r,sizeof r)==0);
    a.omega = (Vec){100,100,0};
    assert(zrigidccd_sweep(&wall,&a,2,0,&r)==ZRIGIDCCD_INVALID);
    assert(memcmp(before,&r,sizeof r)==0);
    assert(zrigidccd_distance(&a,&wall,2,&r)==ZRIGIDCCD_INVALID);
    assert(memcmp(before,&r,sizeof r)==0);
}

static void guards(void)
{
    Body a = ball;
    Result r = {.time=42};
    assert(zrigidccd_sweep(NULL,&wall,1,0,&r)==ZRIGIDCCD_INVALID);
    assert(zrigidccd_sweep(&a,&wall,1,0,NULL)==ZRIGIDCCD_INVALID);
    assert(zrigidccd_distance(&a,&wall,0,(Result *)(void *)&a)==ZRIGIDCCD_INVALID);
    assert(zrigidccd_sweep(&a,&wall,-1,0,&r)==ZRIGIDCCD_INVALID);
    assert(zrigidccd_sweep(&a,&wall,1,NAN,&r)==ZRIGIDCCD_INVALID);
    a.radius = 0;
    assert(zrigidccd_sweep(&a,&wall,1,0,&r)==ZRIGIDCCD_INVALID);
    a = ball;
    a.rotation.w = 0;
    assert(zrigidccd_sweep(&a,&wall,1,0,&r)==ZRIGIDCCD_INVALID);
    a = ball;
    a.velocity.x = DBL_MAX;
    assert(zrigidccd_sweep(&a,&wall,2,0,&r)==ZRIGIDCCD_INVALID);
    a.velocity.x = NAN;
    assert(zrigidccd_sweep(&a,&wall,1,0,&r)==ZRIGIDCCD_INVALID);
    assert(r.time==42 && !zrigidccd_digest(NULL));
}

int main(void)
{
    uint64_t digest = linear() ^ spinning();
    paths();
    rotated();
    hull();
    guards();
    angular_bounds();
    scales();
    printf("%016" PRIx64 "\n",digest);
    return 0;
}
