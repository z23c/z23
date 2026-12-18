/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zspringnet/zspringnet.h"
#undef NDEBUG
#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

static zsn_work w;
static const double dt = 1.0/30, k = 1e6;

static zsn_response sample(const double d[3], double rest)
{
    zsn_response r;
    assert(zsn_spring((zsn_vec){d[0],d[1],d[2]},rest,17,0.25,&r));
    return r;
}

static void jacobian(double rest)
{
    double d[] = {0.71,-1.23,0.49};
    zsn_response r = sample(d,rest);
    double h = 1e-5, tangent[] = {-d[1],d[0],0};
    double raw = 0, safe = 0;
    for (int j = 0; j < 3; ++j) {
        double saved = d[j];
        d[j] = saved+h;
        zsn_vec plus = sample(d,rest).force;
        d[j] = saved-h;
        zsn_vec minus = sample(d,rest).force;
        d[j] = saved;
        double diff[] = {plus.x-minus.x,plus.y-minus.y,plus.z-minus.z};
        for (int i = 0; i < 3; ++i) {
            double a = r.projected_dx.a[i][j];
            assert(fabs(diff[i]/(2*h)-r.dx.a[i][j]) < 1e-7);
            assert(a == r.projected_dx.a[j][i]);
            assert(r.dv.a[i][j] == 0.25*a);
            raw += tangent[i]*r.dx.a[i][j]*tangent[j];
            safe += tangent[i]*a*tangent[j];
        }
    }
    if (rest > 2) assert(raw > 0 && fabs(safe) < 1e-13);
    else assert(raw < 0 && safe == raw);
}

static zsn_net chain(size_t count)
{
    zsn_net s = {.count=count, .edges=count-1, .alpha=0.2, .gravity={0,-9.81,0}};
    s.node[0].mode = ZSN_PIN;
    for (size_t i = 1; i < count; ++i) {
        s.node[i] = (zsn_node){.mass=1, .x={0,-(double)i,0}};
        s.edge[i-1] = (zsn_edge){i-1,i,1,k,0.004};
    }
    return s;
}

static zsn_report measure(const zsn_net *s)
{
    zsn_report r;
    assert(zsn_measure(s,&w,&r));
    return r;
}

static void first_step(void)
{
    zsn_net s = chain(2);
    s.node[1].v.y = -0.75;
    s.node[1].x.y = -1.125;
    double rhs = -0.75 + dt*(k*0.125 - 9.81);
    double a = 1 + dt*(s.alpha + k*(s.edge[0].beta + dt));
    assert(zsn_step(&s,&w,dt));
    assert(fabs(s.node[1].v.y - rhs/a) < 1e-13);
    assert(fabs(s.node[1].x.y - (-1.125 + dt*rhs/a)) < 1e-14);
}

static void sag(size_t count)
{
    zsn_net s = chain(count);
    s.node[count-1].x.y -= 0.125;
    double previous = measure(&s).energy;
    for (int step = 0; step < 100; ++step) {
        assert(zsn_step(&s,&w,dt));
        zsn_report r = measure(&s);
        assert(r.energy <= previous + 1e-13);
        if (step < 5) assert(r.energy < previous);
        previous = r.energy;
        for (size_t i = 1; i < count; ++i) {
            assert(fabs(s.node[i].x.y + (double)i) < 0.126);
            assert(fabs(s.node[i].v.y) < 4);
        }
    }
    for (size_t i = 1; i < count; ++i) {
        double extension = s.node[i-1].x.y-s.node[i].x.y-1;
        assert(fabs(extension-(count-i)*9.81/k) < 1e-12);
    }
    assert(measure(&s).residual < 1e-8);
}

static void constraints(void)
{
    zsn_net s = chain(3);
    s.node[0].v.x = 100;
    s.node[1].mode = ZSN_PLANE;
    s.node[1].normal = (zsn_vec){2,-3,4};
    s.node[1].v = (zsn_vec){1,2,3};
    s.node[2].x = (zsn_vec){0.3,-1.6,0.2};
    s.edge[s.edges++] = (zsn_edge){0,2,1.8,k,0.01};
    for (int i = 0; i < 64; ++i) {
        assert(zsn_step(&s,&w,dt));
        zsn_vec p = s.node[0].x, v = s.node[1].v, x = s.node[1].x;
        assert(p.x == 0 && p.y == 0 && p.z == 0 && s.node[0].v.x == 0);
        assert(fabs(2*v.x-3*v.y+4*v.z) < 1e-12);
        assert(fabs(2*x.x-3*x.y+4*x.z-3) < 1e-12);
        if (i == 0) assert(fabs(v.x)+fabs(v.z) > 1e-4);
    }
}

static void reject(zsn_net *s, double h)
{
    zsn_net before;
    memcpy(&before,s,sizeof before);
    assert(!zsn_step(s,&w,h));
    assert(memcmp(s,&before,sizeof before) == 0);
}

static void guards(void)
{
    zsn_net s = chain(2);
    zsn_report r;
    assert(!zsn_step(NULL,&w,dt));
    assert(!zsn_step(&s,NULL,dt));
    assert(!zsn_measure(&s,&w,NULL));
    assert(!zsn_measure(NULL,&w,&r));
    assert(!zsn_spring((zsn_vec){1,0,0},1,1,0,NULL));
    union { zsn_net net; zsn_work scratch; zsn_report result; } u = {.net=s};
    assert(!zsn_step(&u.net,&u.scratch,dt));
    assert(!zsn_measure(&u.net,&w,&u.result));
    assert(!zsn_measure(&s,&u.scratch,&u.result));
    reject(&s,0);
    reject(&s,NAN);
    reject(&s,DBL_MAX);
    s.count = ZSN_NODES+1;
    reject(&s,dt);
    s = chain(2);
    s.edges = ZSN_EDGES+1;
    reject(&s,dt);
    s = chain(2);
    s.edge[0].j = 2;
    reject(&s,dt);
    s = chain(2);
    s.node[1].mass = 0;
    reject(&s,dt);
    s = chain(2);
    s.node[1].x.y = 0;
    reject(&s,dt);
    s = chain(2);
    s.node[1].mode = ZSN_PLANE;
    reject(&s,dt);
    s = chain(2);
    s.edge[0].stiffness = -1;
    reject(&s,dt);
    s = chain(2);
    s.edge[0].beta = -1;
    reject(&s,dt);
    s = chain(2);
    s.alpha = -1;
    reject(&s,dt);
    s = chain(2);
    s.node[1].v.x = NAN;
    reject(&s,dt);
    s = chain(2);
    s.node[1].x.x = DBL_MAX;
    reject(&s,dt);
    s = (zsn_net){.count=1,.node={{.mass=1,.v={1e-200,0,0}}}};
    reject(&s,1e200);
    s.node[0].mass = 1e-200;
    s.node[0].v.x = 1e-150;
    reject(&s,1e150);
    s.node[0].mass = 1;
    s.node[0].mode = ZSN_PLANE;
    s.node[0].normal.x = 2.7e-162;
    s.node[0].v.x = 1;
    assert(zsn_step(&s,&w,dt) && s.node[0].v.x == 0);
}

int main(void)
{
    jacobian(0.87);
    jacobian(2.3);
    first_step();
    sag(2);
    sag(5);
    constraints();
    guards();
    zsn_net s = chain(2);
    s.gravity.y = -10;
    s.node[1].x.y = -1.125;
    zsn_report r = measure(&s);
    assert(r.energy == 7801.25 && r.residual == 124990);
    assert(r.digest == UINT64_C(0x7e1e753f30f7982f));
    assert(r.digest == measure(&s).digest);
    s.node[1].x.y = -1;
    assert(r.digest != measure(&s).digest);
    printf("%016" PRIx64 "\n",r.digest);
    return 0;
}
