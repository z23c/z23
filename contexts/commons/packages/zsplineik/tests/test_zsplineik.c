/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zsplineik/zsplineik.h"
#undef NDEBUG
#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

typedef zsi_vec vec;
static const vec up = {0,0,1};
static uint64_t digest = UINT64_C(14695981039346656037);
static void record(double x)
{
    uint64_t v = (uint64_t)llround(x*1e7);
    for (unsigned i = 0; i < 8; ++i) {
        digest = (digest ^ (v & 255)) * UINT64_C(1099511628211);
        v >>= 8;
    }
}

static double dot(vec a, vec b) { return a.x*b.x+a.y*b.y+a.z*b.z; }
static double dist(vec a, vec b) { return hypot(hypot(a.x-b.x,a.y-b.y),a.z-b.z); }

static void frame(zsi_frame f)
{
    vec t = f.t, n = f.n, b = f.b;
    vec cross = {t.y*n.z-t.z*n.y,t.z*n.x-t.x*n.z,t.x*n.y-t.y*n.x};
    assert(fabs(dot(t,t)-1) < 1e-12);
    assert(fabs(dot(n,n)-1) < 1e-12);
    assert(fabs(dot(b,b)-1) < 1e-12);
    assert(fabs(dot(cross,b)-1) < 1e-12);
    assert(fabs(dot(t,n)) < 1e-12);
    assert(fabs(dot(t,b)) < 1e-12);
    assert(fabs(dot(n,b)) < 1e-12);
}

static void analytical(void)
{
    vec p = {0}, q = {2,0,0}, m = {1,0,0}, n = {4,0,0};
    zsi_cubic c = zsi_hermite(p,q,m,n);
    zsi_span t;
    assert(zsi_build(&c,1,&t,1));
    for (int i = 0; i <= 100; ++i) {
        double x = i/100.0, u;
        zsi_sample v;
        assert(zsi_inverse(&t,1,x+x*x*x,&u));
        assert(fabs(u-x) < 1e-10);
        assert(zsi_eval(c,u,&v));
        assert(fabs(v.d1.x-(1+3*x*x)) < 1e-12);
        assert(fabs(v.d2.x-6*x) < 1e-12);
        assert(v.curvature == 0);
        record(u);
    }
    assert(zsi_catmull((vec){-1,0,0},p,(vec){0,4,0},(vec){0,4,9},&c));
    assert(dist(c.m,(vec){4.0/3,4.0/3,0}) < 1e-14);
    assert(dist(c.n,(vec){0,2.4,2.4}) < 1e-14);
    assert(!zsi_catmull(p,p,q,m,&c));
}

enum { COUNT = 512 };
static const double radius = 2, angle = 2;

static vec position(double a, double h)
{
    return (vec){radius*cos(a),radius*sin(a),h*a};
}

static vec tangent(double a, double h)
{
    double step = angle/COUNT;
    return (vec){-step*radius*sin(a),step*radius*cos(a),step*h};
}

static void bones(const zsi_span *table)
{
    double lengths[] = {0.3,0.65,0.53,0.9,0.8};
    zsi_joint joints[6], base[6];
    assert(zsi_chain(table,COUNT,lengths,5,up,1.2,joints,6));
    assert(zsi_chain(table,COUNT,lengths,5,up,0,base,6));
    double traveled = 0;
    for (int i = 1; i <= 5; ++i) {
        zsi_frame f = joints[i].frame;
        frame(f);
        assert(fabs(dist(joints[i-1].frame.p,f.p)-lengths[i-1]) < 1e-9);
        assert(joints[i].u > joints[i-1].u);
        traveled += lengths[i-1];
        assert(fabs(dot(f.n,base[i].frame.n)-cos(1.2*traveled/3.18)) < 1e-12);
        record(f.n.z);
    }
}

static void helix(double h)
{
    zsi_cubic curves[COUNT];
    zsi_span table[COUNT];
    for (int i = 0; i < COUNT; ++i) {
        double a = angle*i/COUNT, b = angle*(i+1)/COUNT;
        curves[i] = zsi_hermite(position(a,h),position(b,h),tangent(a,h),tangent(b,h));
    }
    assert(zsi_build(curves,COUNT,table,COUNT));
    double length = table[COUNT-1].end;
    assert(fabs(length-hypot(radius,h)*angle) < 1e-7);
    record(length);
    vec previous = position(0,h);
    double step = angle/97, chord = hypot(2*radius*sin(step/2),h*step);
    for (int i = 0; i <= 97; ++i) {
        double u, f = i/97.0;
        zsi_sample v;
        assert(zsi_inverse(table,COUNT,length*f,&u));
        assert(fabs(u-COUNT*f) < 1e-10);
        assert(zsi_at(table,COUNT,u,&v));
        if (!h) assert(fabs(v.curvature-1/radius) < 1e-5);
        if (i) assert(fabs(dist(previous,v.p)-chord) < 1e-10);
        previous = v.p;
        record(v.p.y);
    }
    bones(table);
}

static void inflection(void)
{
    zsi_cubic c = {{-1,-1,0},{1,1,0},{2,6,0},{2,6,0}};
    zsi_frame f;
    zsi_sample v;
    assert(zsi_eval(c,0,&v));
    assert(zsi_start(v,(vec){0,1,0},&f));
    for (int i = 1; i <= 200; ++i) {
        vec old = f.n;
        assert(zsi_eval(c,i/200.0,&v));
        assert(zsi_transport(f,v,&f));
        frame(f);
        assert(dot(old,f.n) > 0.999);
        assert(f.b.z > 1-1e-12);
        if (i == 100) assert(v.curvature == 0);
        if (i == 99) assert(v.d2.y < 0);
        if (i == 101) assert(v.d2.y > 0);
        record(f.n.y);
    }
}

static void closed_span(void)
{
    zsi_cubic c[] = {{{0,0,0},{0,0,0},{1,0,0},{0,1,0}},
                     {{0,0,0},{0,3,0},{0,3,0},{0,3,0}}};
    zsi_span t[2];
    zsi_joint j[2];
    double length = 1;
    assert(zsi_build(c,2,t,2));
    assert(zsi_chain(t,2,&length,1,up,0,j,2));
    assert(dist(j[1].frame.p,(vec){0,1,0}) < 1e-12);
}

static void guards(void)
{
    zsi_cubic c = {{0,0,0},{1,0,0},{1,6,0},{1,-6,0}};
    zsi_span t;
    zsi_joint j[3];
    double lengths[] = {1.2,0.2}, u;
    assert(!zsi_build(NULL,1,&t,1));
    assert(!zsi_build(&c,1,&t,0));
    assert(!zsi_build(&c,SIZE_MAX,&t,SIZE_MAX));
    assert(!zsi_build(&t.curve,1,&t,1));
    assert(zsi_build(&c,1,&t,1));
    assert(!zsi_inverse(&t,1,NAN,&u));
    assert(!zsi_inverse(&t,1,0,&t.end));
    assert(!zsi_inverse(&t,1,0,NULL));
    assert(!zsi_chain(&t,1,lengths,2,up,0,j,2));
    assert(!zsi_chain(&t,1,&j[0].u,1,up,0,j,3));
    assert(!zsi_chain(&t,1,lengths,SIZE_MAX-1,up,0,j,SIZE_MAX));
    assert(!zsi_chain(&t,1,lengths,2,up,NAN,j,3));
    assert(zsi_chain(&t,1,lengths,2,up,0,j,3));
    assert(j[1].u < 0.5 && fabs(dist(j[1].frame.p,c.p)-1.2) < 1e-9);
    lengths[0] = 4;
    assert(!zsi_chain(&t,1,lengths,1,up,0,j,3));
    lengths[0] = lengths[1] = DBL_MAX;
    assert(!zsi_chain(&t,1,lengths,2,up,0,j,3));
    c.q.x = NAN;
    assert(!zsi_build(&c,1,&t,1));
    c.q.x = DBL_MAX;
    assert(!zsi_build(&c,1,&t,1));
}

int main(void)
{
    analytical();
    helix(0);
    helix(0.7);
    inflection();
    closed_span();
    guards();
    printf("%016" PRIx64 "\n",digest);
    return 0;
}
