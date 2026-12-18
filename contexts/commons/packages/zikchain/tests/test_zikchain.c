/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zikchain/zikchain.h"
#undef NDEBUG
#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

static const double pi = 3.14159265358979323846;

static zik_vec diff(zik_vec a, zik_vec b)
{
    return (zik_vec){a.x-b.x,a.y-b.y,a.z-b.z};
}

static double dot(zik_vec a, zik_vec b)
{
    return a.x*b.x+a.y*b.y+a.z*b.z;
}

static double dist(zik_vec a, zik_vec b)
{
    zik_vec d = diff(a,b);
    return sqrt(dot(d,d));
}

static void chain(zik_node *a, zik_vec goal)
{
    a[0] = (zik_node){0};
    for (size_t i = 1; i <= 5; ++i)
        a[i] = (zik_node){.parent=i-1,.position={0,0,(double)i}};
    a[5].target = goal;
    a[5].driven = true;
}

static void lengths(const zik_node *a, size_t n)
{
    for (size_t i = 1; i < n; ++i)
        assert(fabs(dist(a[i].position,a[a[i].parent].position)-1) < 1e-12);
}

static uint64_t reaching(void)
{
    zik_vec targets[] = {{1.2,-0.7,2.3},{-1,2,-1.7},{0,0,2},{0,0,0},{3,2,3}};
    zik_result r;
    zik_node a[6];
    for (size_t i = 0; i < sizeof targets/sizeof *targets; ++i) {
        chain(a,targets[i]);
        assert(zik_fabrik(a,6,6,2000,1e-11,&r));
        assert(r.residual < 1e-9);
        assert(dist(a[5].position,targets[i]) < 1e-9);
        lengths(a,6);
    }
    chain(a,(zik_vec){60,80,0});
    assert(zik_fabrik(a,6,6,100,1e-11,&r));
    lengths(a,6);
    assert(fabs(r.residual-95) < 1e-12);
    for (int i = 1; i <= 5; ++i)
        assert(dist(a[i].position,(zik_vec){0.6*i,0.8*i,0}) < 1e-12);
    return r.digest;
}

static void limits(void)
{
    zik_node a[6];
    zik_result r;
    chain(a,(zik_vec){20,0,0});
    for (int i = 1; i <= 5; ++i) {
        a[i].kind = ZIK_CONE;
        a[i].swing = pi/4;
    }
    assert(zik_fabrik(a,6,6,100,1e-11,&r));
    lengths(a,6);
    zik_vec prior = {0,0,1};
    for (int i = 1; i <= 5; ++i) {
        zik_vec d = diff(a[i].position,a[i-1].position);
        assert(acos(fmin(1,dot(d,prior))) <= pi/4+1e-9);
        prior = d;
    }
    assert(r.residual < 15.4);
    a[1].driven = true;
    a[1].target = (zik_vec){2,0,0};
    assert(zik_fabrik(a,2,2,20,0,&r));
    assert(fabs(r.residual-sqrt(5-2*sqrt(2))) < 1e-12);
    a[1].kind = ZIK_HINGE;
    a[1].low = -0.2;
    a[1].high = 0.3;
    assert(zik_fabrik(a,2,2,20,0,&r));
    assert(dist(a[1].position,(zik_vec){sin(0.3),0,cos(0.3)}) < 1e-12);
}

static void frames(void)
{
    zik_node a[6];
    zik_result r;
    chain(a,(zik_vec){0});
    a[1].kind = ZIK_CONE;
    a[1].twist = pi;
    a[1].high = pi/2;
    a[2].kind = ZIK_HINGE;
    a[2].low = a[2].high = pi/2;
    a[2].driven = true;
    a[2].target = (zik_vec){0,1,1};
    assert(zik_fabrik(a,3,3,20,0,&r));
    assert(r.residual < 1e-12);
    a[1].kind = ZIK_FREE;
    a[1].position = (zik_vec){-sqrt(0.5),0,sqrt(0.5)};
    a[2].position = (zik_vec){0,0,sqrt(2)};
    a[2].target = (zik_vec){0,0,3};
    assert(zik_fabrik(a,3,3,20,0,&r));
    assert(fabs(r.residual-(3-sqrt(2))) < 1e-12);
}

static void branching(void)
{
    zik_node a[5] = {
        {.position={0,0,0}}, {.position={0,0,1}},
        {.parent=1,.position={1,0,1},.driven=true,.target={1,0.6,0.8}},
        {.parent=1,.position={-1,0,1},.driven=true,.target={-1,0.6,0.8}},
        {.parent=1,.position={0,0,2},.driven=true,.target={0,1.6,0.8}}
    };
    zik_result r;
    assert(zik_fabrik(a,5,5,10000,1e-11,&r));
    assert(r.residual < 1e-9);
    lengths(a,5);
    for (int i = 2; i <= 4; ++i) assert(dist(a[i].position,a[i].target) < 1e-9);
}

static void arm_init(zik_joint *a)
{
    for (int i = 0; i < 4; ++i)
        a[i] = (zik_joint){.axis={0,0,1},.link={1,0,0},.low=-pi,.high=pi};
}

static uint64_t tracking(void)
{
    zik_joint a[4];
    arm_init(a);
    zik_goal g = {.position={3,0,0},.damping=0.03,.steps=1,.tolerance=1e-11};
    zik_result r;
    double last = 1;
    for (int step = 0; step < 200 && last > g.tolerance; ++step) {
        double old[4];
        for (int i = 0; i < 4; ++i) old[i] = a[i].angle;
        assert(zik_dls(a,4,4,&g,&r));
        for (int i = 0; i < 4; ++i) assert(fabs(a[i].angle-old[i]) <= 0.2+1e-14);
        assert(r.residual <= last);
        last = r.residual;
    }
    assert(last < 1e-9);
    g.position = (zik_vec){2,2,0};
    g.orientation_weight = 1;
    g.orientation = (zik_quat){sqrt(0.5),{0,0,sqrt(0.5)}};
    g.steps = 500;
    assert(zik_dls(a,4,4,&g,&r));
    assert(r.residual < 1e-9);
    double q = 0, x = 0, y = 0;
    for (int i = 0; i < 4; ++i) {
        q += a[i].angle;
        x += cos(q);
        y += sin(q);
    }
    assert(hypot(x-2,y-2) < 1e-9 && fabs(sin(q)-1) < 1e-9 && fabs(cos(q)) < 1e-9);
    return r.digest;
}

static void spatial(void)
{
    zik_joint a[4];
    arm_init(a);
    a[1].axis = (zik_vec){0,1,0};
    double s = sqrt(0.5);
    zik_goal g = {.position={s+0.5,s+0.5,-s},.damping=0.02,
                  .steps=150,.tolerance=1e-11,.orientation_weight=1};
    double c = cos(pi/8), t = sin(pi/8);
    g.orientation = (zik_quat){c*c,{-t*t,c*t,c*t}};
    zik_result r;
    assert(zik_dls(a,2,4,&g,&r));
    assert(r.residual < 1e-9);
    assert(fabs(a[0].angle-pi/4) < 1e-9 && fabs(a[1].angle-pi/4) < 1e-9);
}

static void posture(void)
{
    zik_joint a[4];
    arm_init(a);
    a[0].link = (zik_vec){0,0,1};
    a[0].rest = 0.4;
    a[1].rest = -0.4;
    zik_goal g = {.position={3,0,1},.damping=0.05,.steps=100,.tolerance=1e-10};
    zik_result before, after;
    assert(zik_dls(a,4,4,&g,&before));
    g.bias = 0.5;
    assert(zik_dls(a,4,4,&g,&after));
    assert(after.residual <= before.residual);
    assert(fabs(a[0].angle-0.4) < 1e-8 && fabs(a[1].angle+0.4) < 1e-8);
    arm_init(a);
    a[1].angle = pi/2;
    a[2].angle = -pi/2;
    a[0].rest = 0.2;
    a[1].rest = pi/2-0.2;
    a[2].rest = -pi/2-0.2;
    g.position = (zik_vec){2,1,0};
    assert(zik_dls(a,3,4,&g,&after));
    assert(after.residual <= g.tolerance && a[0].angle > 0.1);
}

static void guards(void)
{
    zik_node a[6];
    chain(a,(zik_vec){1,1,1});
    zik_result r;
    assert(!zik_fabrik(NULL,6,6,10,0,&r));
    assert(!zik_fabrik(a,6,6,10,0,NULL));
    assert(!zik_fabrik(a,6,5,10,0,&r));
    assert(!zik_fabrik(a,6,SIZE_MAX,10,0,&r));
    assert(!zik_fabrik(a,6,6,10,NAN,&r));
    assert(!zik_fabrik(a,6,6,10,0,(void *)(a+2)));
    a[2].kind = ZIK_CONE;
    a[2].swing = -1;
    assert(!zik_fabrik(a,6,6,10,0,&r));
    a[2].kind = ZIK_HINGE;
    a[2].low = 1;
    assert(!zik_fabrik(a,6,6,10,0,&r));
    a[2].low = 0;
    a[5].target.x = DBL_MAX;
    assert(!zik_fabrik(a,6,6,10,0,&r));
    a[5].target.x = NAN;
    assert(!zik_fabrik(a,6,6,10,0,&r));
    a[5].target.x = 1;
    a[2].position = a[1].position;
    assert(!zik_fabrik(a,6,6,10,0,&r));
}

static void arm_guards(void)
{
    zik_joint a[4];
    arm_init(a);
    zik_result r;
    zik_goal g = {.steps=10,.damping=0.1};
    assert(!zik_dls(a,4,4,NULL,&r));
    assert(!zik_dls(NULL,4,4,&g,&r));
    assert(!zik_dls(a,4,4,&g,NULL));
    assert(!zik_dls(a,4,3,&g,&r));
    assert(!zik_dls(a,SIZE_MAX,SIZE_MAX,&g,&r));
    assert(!zik_dls(a,4,4,(void *)a,&r));
    assert(!zik_dls(a,4,4,&g,(void *)&g));
    assert(!zik_dls(a,4,4,&g,(void *)a));
    g.damping = 0;
    assert(!zik_dls(a,4,4,&g,&r));
    g.damping = 0.1;
    a[1].angle = NAN;
    assert(!zik_dls(a,4,4,&g,&r));
    a[1].angle = 0;
    a[1].link.x = 0;
    assert(!zik_dls(a,4,4,&g,&r));
}

int main(void)
{
    uint64_t h = reaching(), d = tracking();
    assert(h == reaching() && d == tracking());
    limits();
    frames();
    branching();
    spatial();
    posture();
    guards();
    arm_guards();
    for (int i = 0; i < 8; ++i) {
        h = (h ^ (d & 255))*UINT64_C(1099511628211);
        d >>= 8;
    }
    printf("%016" PRIx64 "\n",h);
    return 0;
}
