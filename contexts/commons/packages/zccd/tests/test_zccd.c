/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zccd/zccd.h"
#undef NDEBUG
#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

static uint64_t digest=UINT64_C(14695981039346656037);

static void check(double actual, double expected)
{
    assert(fabs(actual-expected)<1e-9);
    uint64_t sample=(uint64_t)llround(actual*1e6);
    for (unsigned i=0; i<8; ++i) {
        digest=(digest^(uint8_t)sample)*UINT64_C(1099511628211);
        sample>>=8;
    }
}

static void analytic(void)
{
    zccd_body a={.radius=1,.velocity={6,0,0}};
    zccd_body b={.radius=1,.center={5,1,0},.velocity={-1,0,0}};
    zccd_contact c;
    assert(zccd_sweep(&a,&b,1,&c)==ZCCD_HIT);
    check(c.time,(5-sqrt(3))/7);
    check(c.normal.y,0.5);
    b.center.y=2;
    assert(zccd_sweep(&a,&b,1,&c)==ZCCD_HIT);
    check(c.time,5.0/7);
    b.center.y+=1e-7;
    assert(zccd_sweep(&a,&b,1,&c)==ZCCD_MISS);
    b.center=(zccd_vec){2.000001,0,0};
    assert(zccd_sweep(&a,&b,1,&c)==ZCCD_HIT);
    assert(c.time>0);
    check(c.time,1e-6/7);
    a=(zccd_body){.kind=ZCCD_BOX,.center={0,8,0},.half={2,1,1},.velocity={0,-4,0}};
    b=(zccd_body){.kind=ZCCD_PLANE,.half={0,2,0},.center={0,1,0}};
    assert(zccd_sweep(&b,&a,2,&c)==ZCCD_HIT);
    check(c.time,1.5);
    check(c.normal.y,1);
}

static void step_miss(void)
{
    zccd_body a={.radius=1};
    zccd_body b={.radius=1,.center={3,0,0},.velocity={0,4,0}};
    zccd_frame f;
    assert(zccd_step(&a,&b,1,1,1,0,&f)==ZCCD_MISS);
    check(f.contact.time,1);
    check(f.contact.distance,3);
    check(f.contact.normal.x,0.6);
    check(f.contact.normal.y,0.8);
    check(f.contact.normal.z,0);
}

static void bullet(void)
{
    zccd_body a={.radius=0.02,.velocity={1000,0,0}};
    zccd_body wall={.kind=ZCCD_BOX,.half={0.005,2,2},.center={5,0,0}};
    zccd_frame f;
    zccd_contact c;
    double dt=1.0/60;
    assert(zccd_speculate(&a,&wall,dt,0,&c)==ZCCD_HIT);
    check(c.distance,4.975);
    assert(zccd_step(&a,&wall,dt,1,0,0,&f)==ZCCD_HIT);
    check(f.contact.time,0.004975);
    check(f.center[0].x,4.975);
    check(f.velocity[0].x,0);
    assert(zccd_step(&a,&wall,dt,1,0,1,&f)==ZCCD_HIT);
    check(f.center[0].x,2*4.975-dt*1000);
    zccd_body pin={.kind=ZCCD_CAPSULE,.center={5,0,0},.half={0,1,0},.radius=0.1};
    assert(zccd_step(&a,&pin,dt,1,1,1,&f)==ZCCD_HIT);
    check(f.center[0].x,4.88);
    check(f.center[1].x,5+1000*dt-4.88);
}

static void rotating(void)
{
    zccd_body a={.kind=ZCCD_BOX,.center={0,1,0},.half={2,0.1,0.2},.omega={0,0,4}};
    zccd_body b={.kind=ZCCD_PLANE,.half={0,1,0}};
    zccd_contact c;
    double root=(asin(1/sqrt(4.01))-atan(0.05))/4;
    assert(zccd_sweep(&a,&b,1,&c)==ZCCD_HIT);
    check(c.time,root);
    b=(zccd_body){.kind=ZCCD_BOX,.half={4,1,4},.center={0,-1,0}};
    assert(zccd_sweep(&a,&b,1,&c)==ZCCD_HIT);
    check(c.time,root);
}

static void hull(void)
{
    zccd_body a={.kind=ZCCD_HULL,.count=4,
        .vertices={{1,-1,-1},{1,1,-1},{1,0,1},{-1,0,0}}};
    zccd_body b={.radius=0.5,.center={4,0,0},.velocity={1,0,0}};
    zccd_contact c;
    assert(zccd_sweep(&a,&b,4,&c)==ZCCD_MISS);
    b.velocity=(zccd_vec){0,1,0};
    assert(zccd_sweep(&a,&b,4,&c)==ZCCD_MISS);
    assert(zccd_speculate(&a,&b,4,0.1,&c)==ZCCD_MISS);
    b.velocity=(zccd_vec){-1,0,0};
    assert(zccd_sweep(&a,&b,4,&c)==ZCCD_HIT);
    check(c.time,2.5);
    assert(zccd_distance(&a,&b,4,&c)==ZCCD_HIT);
    check(c.distance,0);
}

static void guards(void)
{
    zccd_body a={.radius=1}, b={.radius=2};
    zccd_contact c={.time=77};
    assert(zccd_sweep(NULL,&b,1,&c)==ZCCD_INVALID);
    assert(zccd_distance(&a,&b,0,NULL)==ZCCD_INVALID);
    assert(zccd_sweep(&a,&a,1,&c)==ZCCD_INVALID);
    assert(zccd_sweep(&a,&b,1,(zccd_contact *)(void *)&a)==ZCCD_INVALID);
    assert(zccd_sweep(&a,&b,NAN,&c)==ZCCD_INVALID);
    assert(zccd_sweep(&a,&b,DBL_MAX,&c)==ZCCD_INVALID);
    a.velocity.x=DBL_MAX;
    assert(zccd_sweep(&a,&b,2,&c)==ZCCD_INVALID);
    a.velocity.x=NAN;
    assert(zccd_sweep(&a,&b,1,&c)==ZCCD_INVALID);
    check(c.time,77);
}

int main(void)
{
    analytic();
    step_miss();
    bullet();
    rotating();
    hull();
    guards();
    printf("%016" PRIx64 "\n",digest);
    return 0;
}
