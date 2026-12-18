/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zspringbone/zspringbone.h"
#undef NDEBUG
#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

typedef zsb_vec V;
static const zsb_pose identity = {.w=1};
static const zsb_bone link = {{1,0,0},0.2,0.85};

static double distance(V a, V b)
{
    return hypot(hypot(a.x-b.x,a.y-b.y),a.z-b.z);
}

static V along(V root, double angle, double x, double y)
{
    return (V){root.x+x*cos(angle),root.y+y,root.z-x*sin(angle)};
}

static uint64_t mix(uint64_t hash, double x)
{
    return (hash^(uint64_t)llround(x*1e5))*UINT64_C(1099511628211);
}

static void segment(V a, V b, double angle, unsigned *limits)
{
    assert(fabs(distance(a,b)-link.length)<1e-10);
    double x = b.x-a.x, z = b.z-a.z;
    double theta = atan2(hypot(b.y-a.y,x*sin(angle)+z*cos(angle)),
                         x*cos(angle)-z*sin(angle));
    assert(theta<=link.cone+1e-9);
    if (fabs(theta-link.cone)<1e-8) ++*limits;
}

static uint64_t sweep(void)
{
    zsb_chain c;
    zsb_bone bones[] = {link,link,link,link,link,link};
    assert(zsb_init(&c,identity,bones,6)==ZSB_OK);
    zsb_frame f = {.dt=1.0/120,.gravity={0,-12,0},.wind={3,25,6},
                   .frequency=12,.turbulence=4,.stiffness=42,.drag=9,
                   .inertia=0.45,.max_lag=0.025};
    unsigned head=0, torso=0, limits=0;
    uint64_t h = UINT64_C(14695981039346656037);
    for (int k=0; k<960; ++k) {
        double t = f.time = k*f.dt;
        double angle = 1.8*sin(2*t);
        V root = {0.3*sin(19*t)+(k>=480 ? 50 : 0),0.2*cos(13*t),0};
        f.parent = (zsb_pose){root,{0,sin(angle/2),0},cos(angle/2)};
        V center = along(root,angle,0.4,-0.127);
        V a = along(root,angle,0.65,-0.19);
        V b = along(root,angle,1.05,-0.19);
        zsb_body bodies[] = {{center,center,0.15},{a,b,0.145}};
        assert(zsb_step(&c,&f,bodies,2)==ZSB_OK);
        assert(distance(c.point[0],root)==0);
        for (size_t i=0; i<=c.count; ++i) {
            V p = c.point[i];
            if (i) segment(c.point[i-1],p,angle,&limits);
            double x = (p.x-root.x)*cos(angle)-(p.z-root.z)*sin(angle);
            V near = along(root,angle,fmin(1.05,fmax(0.65,x)),-0.19);
            double s = distance(p,center)-0.15, r = distance(p,near)-0.145;
            assert(s>=-1e-9 && r>=-1e-9);
            if (fabs(s)<1e-8) ++head;
            if (fabs(r)<1e-8 && x>0.65 && x<1.05) ++torso;
            h = mix(mix(mix(h,p.x),p.y),p.z);
        }
    }
    assert(head && torso && limits);
    return h;
}

static void equilibrium(void)
{
    zsb_chain c;
    zsb_bone bones[] = {link,link,link};
    assert(zsb_init(&c,identity,bones,3)==ZSB_OK);
    zsb_frame f = {.parent=identity,.dt=1.0/120,.gravity={0,-6,0},
                   .stiffness=40,.drag=14};
    double last = 1;
    for (int k=0; k<1200; ++k) {
        assert(zsb_step(&c,&f,NULL,0)==ZSB_OK);
        V p = c.point[1];
        double speed = distance(p,c.previous[1])/f.dt;
        double energy = 0.5*speed*speed + 2 - 8*p.x + 6*p.y;
        assert(energy<=last+1e-12);
        last = energy;
        for (size_t i=1; i<=3; ++i)
            assert(distance(c.point[i],c.previous[i])<0.02);
    }
    for (size_t i=1; i<=3; ++i)
        assert(distance(c.point[i],(V){0.16*i,-0.12*i,0})<1e-10);
}

static void timing(void)
{
    zsb_chain c;
    assert(zsb_init(&c,identity,&link,1)==ZSB_OK);
    zsb_frame f = {.parent=identity,.dt=0.01,.gravity={0,1,0}};
    assert(zsb_step(&c,&f,NULL,0)==ZSB_OK);
    double y = c.point[1].y;
    f.dt = 0.001;
    f.gravity.y = 0;
    f.parent.origin.x = 100;
    f.max_lag = 0.01;
    f.inertia = 1;
    assert(zsb_step(&c,&f,NULL,0)==ZSB_OK);
    assert(fabs(c.previous[1].x-100.19)<1e-7);
    assert(fabs(c.point[1].y-1.1*y*0.2/0.19)<1e-9);
}

static void centerline(void)
{
    zsb_chain c;
    zsb_frame f = {.parent=identity,.dt=0.01};
    zsb_body body = {{0.2,0,-1},{0.2,0,1},0.05};
    assert(zsb_init(&c,identity,&link,1)==ZSB_OK);
    assert(zsb_step(&c,&f,&body,1)==ZSB_OK);
    V p = c.point[1];
    assert(fabs(hypot(p.x-0.2,p.y)-body.radius)<1e-10);
    assert(fabs(distance(p,c.point[0])-link.length)<1e-10);
    zsb_bone locked = link;
    locked.cone = 0;
    assert(zsb_init(&c,identity,&locked,1)==ZSB_OK);
    assert(zsb_step(&c,&f,&body,1)==ZSB_BLOCKED);
    assert(c.point[1].x==link.length && c.last_dt==0);
}

static void guards(void)
{
    zsb_chain c;
    zsb_frame f = {.parent=identity,.dt=0.01};
    assert(zsb_init(NULL,identity,&link,1)==ZSB_INVALID);
    assert(zsb_init(&c,identity,NULL,1)==ZSB_INVALID);
    assert(zsb_init(&c,identity,&link,SIZE_MAX)==ZSB_INVALID);
    assert(zsb_init(&c,identity,&link,0)==ZSB_INVALID);
    assert(zsb_init(&c,identity,&link,1)==ZSB_OK);
    unsigned char saved[sizeof c];
    memcpy(saved,&c,sizeof c);
    assert(zsb_init(&c,identity,c.bones,1)==ZSB_INVALID);
    assert(zsb_step(NULL,&f,NULL,0)==ZSB_INVALID);
    assert(zsb_step(&c,NULL,NULL,0)==ZSB_INVALID);
    assert(zsb_step(&c,&f,NULL,1)==ZSB_INVALID);
    assert(zsb_step(&c,(const void *)&c,NULL,0)==ZSB_INVALID);
    assert(zsb_step(&c,&f,(const void *)c.point,1)==ZSB_INVALID);
    zsb_body body = {.radius=1};
    assert(zsb_step(&c,&f,&body,SIZE_MAX)==ZSB_INVALID);
    assert(zsb_step(&c,&f,&body,1)==ZSB_BLOCKED);
    body.radius = NAN;
    assert(zsb_step(&c,&f,&body,1)==ZSB_INVALID);
    f.stiffness = DBL_MAX;
    assert(zsb_step(&c,&f,NULL,0)==ZSB_INVALID);
    f.stiffness = NAN;
    assert(zsb_step(&c,&f,NULL,0)==ZSB_INVALID);
    assert(!memcmp(saved,&c,sizeof c));
    f.stiffness = 0;
    c.point[1].x = INFINITY;
    assert(zsb_step(&c,&f,NULL,0)==ZSB_INVALID);
}

int main(void)
{
    guards();
    centerline();
    timing();
    equilibrium();
    uint64_t h = sweep();
    assert(h==sweep());
    assert(h==UINT64_C(0xa70045f9b8f03fe5));
    printf("zspringbone %016" PRIx64 "\n",h);
    return 0;
}
