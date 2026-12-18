/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zflocking/zflocking.h"
#undef NDEBUG
#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

static zf_workspace w;
static const zf_motion m = {.05,2,3,.4,.22};

static double dist(zf_vec a, zf_vec b)
{
    return hypot(hypot(a.x-b.x,a.y-b.y),a.z-b.z);
}

static uint64_t swap(size_t n)
{
    zf_agent a[8] = {0};
    for (size_t i=0; i<n; ++i) {
        double angle = 6.283185307179586*i/n;
        double x = 5*cos(angle), y = n==2 ? 0 : 5*sin(angle);
        a[i].radius = .3;
        a[i].position = (zf_vec){x,y,0};
        a[i].goal = (zf_vec){-x,-y,0};
        a[i].velocity = (zf_vec){-x/5,-y/5,0};
    }
    uint64_t h = UINT64_C(14695981039346656037);
    for (int step=0; step<320; ++step) {
        assert(zf_orca(&w,a,n,m,2,NULL,0));
        for (size_t i=0; i<n; ++i)
            for (size_t j=0; j<i; ++j)
                assert(dist(a[i].position,a[j].position)>=a[i].radius+a[j].radius-1e-6);
        h = zf_digest(h,a,n);
    }
    for (size_t i=0; i<n; ++i) assert(dist(a[i].position,a[i].goal)<1e-6);
    return h;
}

static void crush(void)
{
    zf_agent a[9] = {0};
    size_t hits = 0;
    for (int i=0; i<9; ++i) {
        a[i].position = (zf_vec){(i%3-1)*.1,(i/3-1)*.1,0};
        a[i].radius = .5;
    }
    for (int step=0; step<50; ++step) {
        assert(zf_orca(&w,a,9,m,2,NULL,0));
        hits += w.fallbacks;
        for (int i=0; i<9; ++i) {
            assert(dist(a[i].velocity,(zf_vec){0})<=2.00000001);
            assert(a[i].velocity.z==0);
        }
        if (!step) assert(dist(a[4].velocity,(zf_vec){0})<1e-9);
    }
    assert(hits && dist(a[0].position,a[8].position)>1);
}

static void obstacles(void)
{
    zf_agent a = {.radius=.25,.goal={5,0,0}};
    zf_obstacle wall = {{2,-3,0},{2,3,0},0};
    assert(zf_orca(&w,&a,1,m,2,&wall,1));
    assert(fabs(a.velocity.x-1.75/3)<1e-12);
    for (int i=0; i<200; ++i) {
        assert(zf_orca(&w,&a,1,m,2,&wall,1));
        assert(a.position.x<=1.75+1e-9);
    }
    zf_obstacle ball = {{0,0,2},{0,0,2},.25};
    a = (zf_agent){.radius=.25,.goal={0,0,4},.offset={.4,0,0}};
    assert(zf_orca(&w,&a,1,m,3,&ball,1));
    assert(fabs(a.velocity.z-.5)<1e-12 && a.velocity.x>0);
    zf_agent b[2] = {{.radius=.25,.goal={0,0,3}},
                     {.radius=.25,.position={0,0,2}}};
    zf_motion direct = m;
    direct.bias = 0;
    assert(zf_orca(&w,b,2,direct,3,NULL,0));
    assert(fabs(b[0].velocity.z-.25)<1e-12);
}

static void corner(void)
{
    zf_agent a = {.radius=.25,.goal={5,5,0}};
    zf_obstacle disks[] = {{{2,0,0},{2,0,0},.25},{{0,2,0},{0,2,0},.25}};
    assert(zf_orca(&w,&a,1,m,2,disks,2));
    assert(dist(a.velocity,(zf_vec){.5,.5,0})<1e-12);
    zf_obstacle line = {{2,0,0},{2,4,0},.25};
    a = (zf_agent){.radius=.25,.position={0,-2,0},.goal={3,1,0}};
    assert(zf_orca(&w,&a,1,m,2,&line,1));
    assert(fabs(hypot(a.velocity.x,a.velocity.y)-(sqrt(8)-.5)/3)<1e-12);
    zf_agent b[] = {{.radius=.25,.goal={4,4,4}},
                    {.radius=.25,.position={2,0,0}},
                    {.radius=.25,.position={0,2,0}},
                    {.radius=.25,.position={0,0,2}}};
    zf_motion direct = m;
    direct.bias = 0;
    assert(zf_orca(&w,b,4,direct,3,NULL,0));
    assert(dist(b[0].velocity,(zf_vec){.25,.25,.25})<1e-12);
}

static void spatial_swap(void)
{
    zf_agent a[2] = {
        {.radius=.3,.position={0,0,-5},.velocity={0,0,2},.goal={0,0,5}},
        {.radius=.3,.position={0,0,5},.velocity={0,0,-2},.goal={0,0,-5}}
    };
    for (int i=0; i<320; ++i) {
        assert(zf_orca(&w,a,2,m,3,NULL,0));
        assert(dist(a[0].position,a[1].position)>=.6-1e-6);
    }
    for (int i=0; i<2; ++i) assert(dist(a[i].position,a[i].goal)<1e-6);
}

static void boids(void)
{
    zf_flock f = {{-10,-10,-10},{10,10,10},3,-1,1,0,0,1,4};
    zf_agent a[2] = {{.radius=.3},{.radius=.3,.position={0,0,.1}}};
    assert(zf_boids(&w,a,2,m,f));
    assert(a[0].velocity.z==-.2 && a[1].velocity.z==.2);
    assert(a[1].position.z-a[0].position.z>.1);
    a[0].velocity = (zf_vec){1,1,0};
    a[1].velocity = (zf_vec){1,-1,0};
    f.separation = 0;
    f.alignment = 2;
    for (int i=0; i<70; ++i) assert(zf_boids(&w,a,2,m,f));
    for (int i=0; i<2; ++i) assert(dist(a[i].velocity,(zf_vec){1,0,0})<1e-6);
    a[0].position = (zf_vec){1,0,0};
    a[1].position = (zf_vec){0,0,0};
    f.view_cos = .5;
    f.cohesion = 1;
    f.alignment = 0;
    assert(zf_boids(&w,a,2,m,f));
    assert(a[0].velocity.x==1 && a[1].velocity.x>1);
    a[0].position.x = 10;
    assert(zf_boids(&w,a,1,m,f));
    assert(a[0].velocity.x<1);
}

static void guards(void)
{
    zf_agent a = {.radius=1};
    zf_motion bad = m;
    assert(zf_orca(&w,NULL,0,m,2,NULL,0));
    assert(!zf_orca(NULL,&a,1,m,2,NULL,0));
    assert(!zf_orca(&w,NULL,1,m,2,NULL,0));
    assert(!zf_orca(&w,&a,SIZE_MAX,m,2,NULL,0));
    assert(!zf_orca(&w,&a,1,m,2,NULL,1));
    assert(!zf_orca(&w,w.next,1,m,2,NULL,0));
    assert(!zf_orca(&w,&a,1,m,2,(void *)&a,1));
    bad.dt = 0;
    assert(!zf_orca(&w,&a,1,bad,2,NULL,0));
    a.radius = 0;
    assert(!zf_orca(&w,&a,1,m,2,NULL,0));
    a.radius = 1;
    a.goal.x = NAN;
    assert(!zf_orca(&w,&a,1,m,2,NULL,0));
    a.goal.x = DBL_MAX;
    assert(!zf_orca(&w,&a,1,m,2,NULL,0));
    assert(a.position.x==0);
    zf_flock f = {{-1,-1,-1},{1,1,1},1e-6,-1,0,0,0,1,1};
    a = (zf_agent){.position={1e6,0,0},.radius=.5};
    assert(!zf_boids(&w,&a,1,m,f));
    assert(zf_boids(&w,NULL,0,m,f));
    assert(!zf_boids(&w,&a,ZF_MAX+1,m,f));
    assert(!zf_orca(&w,&a,1,m,2,NULL,ZF_MAX+1));
}

int main(void)
{
    guards();
    boids();
    obstacles();
    corner();
    spatial_swap();
    crush();
    uint64_t h = swap(2);
    uint64_t ring = swap(8);
    assert(ring == swap(8) && ring != h);
    printf("%016" PRIx64 "\n",h ^ ring);
    return 0;
}
