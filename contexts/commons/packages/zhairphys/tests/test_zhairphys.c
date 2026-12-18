/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zhairphys/zhairphys.h"
#undef NDEBUG
#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

static double energy(const zh_rod *r)
{
    zh_result s;
    assert(zh_evaluate(r,&s));
    return s.bending+s.twisting;
}

static void derivative(zh_rod *r, double *x, double force)
{
    double old = *x, h = 1e-6;
    *x = old+h;
    double plus = energy(r);
    *x = old-h;
    double minus = energy(r);
    *x = old;
    assert(fabs(force-(minus-plus)/(2*h)) < 1e-6);
}

static double dot(zh_vec a, zh_vec b)
{
    return a.x*b.x+a.y*b.y+a.z*b.z;
}

static zh_vec cross(zh_vec a, zh_vec b)
{
    return (zh_vec){a.y*b.z-a.z*b.y,a.z*b.x-a.x*b.z,a.x*b.y-a.y*b.x};
}

static void accumulate(zh_vec *a, zh_vec b, double factor)
{
    a->x += b.x*factor;
    a->y += b.y*factor;
    a->z += b.z*factor;
}

static void check_gradient(zh_rod *r, const zh_result *s)
{
    zh_vec sum = {0}, angular = {0};
    for (size_t i=0; i<r->n; ++i) {
        zh_vec f = s->at[i].force;
        derivative(r,&r->node[i].x.x,f.x);
        derivative(r,&r->node[i].x.y,f.y);
        derivative(r,&r->node[i].x.z,f.z);
        accumulate(&sum,f,1);
        accumulate(&angular,cross(r->node[i].x,f),1);
        if (i+1<r->n) {
            double torque = s->at[i].torque;
            derivative(r,&r->edge[i].theta,torque);
            /* Rigid spin in a fixed temporal chart includes the change
               in theta needed to compensate reference-frame transport. */
            zh_vec t = s->at[i].t, a = r->edge[i].reference_t;
            accumulate(&angular,t,torque);
            accumulate(&angular,cross(t,cross(a,t)),torque/(1+dot(a,t)));
        }
    }
    assert(fabs(sum.x)+fabs(sum.y)+fabs(sum.z)<1e-12);
    assert(fabs(angular.x)+fabs(angular.y)+fabs(angular.z)<1e-12);
}

/* Quaternion (1,2,3,4) / sqrt(30). */
static zh_vec rotate(zh_vec v)
{
    return (zh_vec){(-20*v.x+4*v.y+22*v.z)/30,
                    (20*v.x-10*v.y+20*v.z)/30,
                    (10*v.x+28*v.y+4*v.z)/30};
}

static void curly(void)
{
    zh_vec x[] = {{0},{1,0,0},{1,1,0.5},{0,1,1},{0,0,1.5},{1,0,2}};
    zh_rod r;
    zh_result s;
    assert(zh_init(&r,x,6,2,3,1));
    for (size_t i=0; i+1<r.n; ++i) r.edge[i].theta = 0.17*(i+1);
    assert(zh_evaluate(&r,&s));
    for (size_t i=1; i+1<r.n; ++i) {
        r.node[i].k1_bar = dot(s.at[i].kb,s.at[i-1].m1);
        r.node[i].k2_bar = dot(s.at[i].kb,s.at[i-1].m2);
        r.node[i].m_bar = s.at[i].integrated;
    }
    for (size_t i=0; i<r.n; ++i) {
        r.node[i].x = rotate(r.node[i].x);
        if (i+1 == r.n) break;
        r.edge[i].reference_t = rotate(r.edge[i].reference_t);
        r.edge[i].reference_u = rotate(r.edge[i].reference_u);
    }
    assert(zh_evaluate(&r,&s) && s.bending+s.twisting<1e-25);
    for (size_t i=0; i<r.n; ++i) {
        assert(dot(s.at[i].force,s.at[i].force)<1e-24);
        assert(fabs(s.at[i].torque)<1e-12);
    }
    check_gradient(&r,&s);
    r.twist = 0;
    r.edge[1].theta += 0.23;
    r.node[2].x.z += 0.08;
    assert(zh_evaluate(&r,&s) && fabs(s.at[1].torque)>0.1);
    check_gradient(&r,&s);
}

static void reversal_sweep(void)
{
    zh_vec x[] = {{0},{1,0,0},{0,0,0}};
    zh_rod r;
    zh_result s;
    assert(zh_init(&r,x,3,1,1,1));
    for (int j=-100; j<=100; ++j) {
        double delta = j*1e-16;
        r.node[2].x.y = delta;
        assert(zh_evaluate(&r,&s));
        assert(fabs(s.at[1].ref_twist)<1e-12 && s.at[1].bishop_u.y>0.999999);
        /* Exercise temporal transport through reversal as well. */
        r.edge[1].reference_t = r.edge[0].reference_t;
        assert(zh_evaluate(&r,&s));
        assert(s.at[1].u.y>0.999999 && fabs(s.at[1].integrated)<1e-12);
        r.edge[1].reference_t = (zh_vec){-1,0,0};
    }
    r.node[2].x.y = 2e-12;
    assert(!zh_evaluate(&r,&s));
}

static void gradients(double bend, double twist)
{
    zh_vec x[] = {{0},{1,0,0},{2,0.6,0.2},{2.7,1,1.1}};
    zh_rod r;
    zh_result s;
    assert(zh_init(&r,x,4,bend,twist,1));
    r.node[1].k1_bar = 0.2;
    r.node[1].k2_bar = 0.4;
    r.node[2].m_bar = 0.12;
    r.edge[1].theta = 0.35;
    r.node[1].x.z += 0.15;
    r.node[2].x.y -= 0.08;
    assert(zh_evaluate(&r,&s));
    assert(fabs(s.at[1].ref_twist)>1e-4);
    check_gradient(&r,&s);
}

static void geometry(void)
{
    zh_vec x[] = {{0},{1,0,0},{2,0,0}};
    zh_rod r;
    zh_result s;
    assert(zh_init(&r,x,3,2,3,1));
    for (int i=0; i<3; ++i)
        r.node[i].x = (zh_vec){i/3.0,2*i/3.0,-2*i/3.0};
    assert(zh_evaluate(&r,&s));
    for (int i=0; i<3; ++i) {
        zh_vec f = s.at[i].force;
        assert(fabs(f.x)+fabs(f.y)+fabs(f.z)<1e-12);
    }
    x[2] = (zh_vec){1,1,0};
    assert(zh_init(&r,x,3,2,3,1));
    r.edge[1].theta = acos(-1)/2;
    assert(zh_evaluate(&r,&s));
    assert(fabs(s.at[1].u.x+1)<1e-14 && fabs(s.at[1].m1.z-1)<1e-14);
    assert(s.at[1].kb.z==2 && s.bending==4);
    r.node[1].k2_bar = 2;
    r.node[1].m_bar = r.edge[1].theta;
    assert(energy(&r)<1e-25);
    r.node[1].x = (zh_vec){0,1,0};
    r.node[2].x = (zh_vec){0,1,1};
    r.edge[0].reference_t = (zh_vec){0,1,0};
    r.edge[0].reference_u = (zh_vec){0,0,1};
    r.edge[1].reference_t = (zh_vec){0,0,1};
    r.edge[1].reference_u = (zh_vec){0,-1,0};
    assert(zh_evaluate(&r,&s) && energy(&r)<1e-25);
    for (int j=0; j<3; ++j) {
        zh_vec f = s.at[j].force;
        assert(fabs(f.x)+fabs(f.y)+fabs(f.z)<1e-12);
    }
    x[2] = x[0];
    assert(zh_init(&r,x,3,1,1,1));
    assert(zh_evaluate(&r,&s));
    assert(s.at[1].u.y==1 && s.at[1].v.z==-1 && isfinite(s.bending));
    assert(s.bending>1e20);
    r.node[2].x.y = 1e-8;
    assert(zh_evaluate(&r,&s));
    assert(fabs(s.at[1].kb.z/4e8-1)<1e-12 && isfinite(s.at[1].force.y));
}

static void beam(void)
{
    enum { N = 18 };
    zh_vec x[N];
    for (int i=0; i<N; ++i) x[i] = (zh_vec){i-0.5,0,0};
    zh_rod r;
    double force = 1e-5, length = x[N-1].x, bend = 1;
    assert(zh_init(&r,x,N,bend,1,1));
    r.node[0].pinned = r.node[1].pinned = true;
    r.node[N-1].load.y = -force;
    zh_step_config c = {.dt=0.35,.damping=0.025,.iterations=4};
    for (int i=0; i<4000; ++i) assert(zh_step(&r,&c));
    double expected = force*length*length*length/(3*bend);
    assert(fabs(-r.node[N-1].x.y/expected-1)<0.05);
    assert(r.node[0].x.x==-0.5 && r.node[1].x.y==0);
}

static void unwind(void)
{
    zh_vec x[] = {{0},{1,0,0},{2,0,0},{3,0,0},{4,0,0}};
    zh_rod r;
    assert(zh_init(&r,x,5,1,1,1));
    r.node[0].pinned = r.node[1].pinned = true;
    r.node[3].pinned = r.node[4].pinned = true;
    r.edge[0].locked = r.edge[3].locked = true;
    r.edge[1].theta = r.edge[2].theta = 1;
    zh_step_config c = {.dt=0.1,.damping=3,.iterations=2};
    double prev = energy(&r);
    assert(prev==1);
    for (int i=0; i<500; ++i) {
        assert(zh_step(&r,&c));
        double e = energy(&r);
        assert(e<=prev && r.edge[1].theta>=0);
        prev = e;
    }
    assert(prev<1e-12 && r.edge[0].theta==0 && r.edge[3].theta==0);
}

static uint64_t guards(void)
{
    zh_vec x[] = {{0},{1,0,0}};
    zh_rod r;
    zh_result s;
    uint64_t a, b;
    assert(!zh_init(NULL,x,2,1,1,1));
    assert(!zh_init(&r,NULL,2,1,1,1));
    assert(!zh_init(&r,x,ZH_CAP+1,1,1,1));
    assert(!zh_init(&r,x,1,1,1,1));
    assert(!zh_init(&r,x,2,-1,1,1));
    assert(!zh_init(&r,x,2,1,NAN,1));
    assert(!zh_init(&r,x,2,1,1,0));
    assert(!zh_init(&r,&r.node[0].x,2,1,1,1));
    assert(zh_init(&r,x,2,1,1,1));
    assert(!zh_evaluate(&r,(zh_result *)(void *)&r));
    assert(!zh_evaluate(NULL,&s) && !zh_evaluate(&r,NULL));
    assert(zh_digest(&r,&a));
    zh_step_config c = {.dt=0.1,.iterations=1,.gravity={0,-1,0},
                        .wind={0,0,1},.drag=1};
    r.node[0].pinned = true;
    zh_rod copy = r;
    assert(zh_step(&r,&c) && zh_step(&copy,&c));
    zh_vec y = r.node[1].x;
    assert(y.y<0 && y.z>0 && fabs(hypot(y.x,hypot(y.y,y.z))-1)<1e-14);
    assert(zh_digest(&r,&b) && a!=b);
    assert(zh_digest(&copy,&a) && a==b);
    c.dt = DBL_MAX;
    assert(!zh_step(&r,&c) && zh_digest(&r,&a) && a==b);
    r.node[1].x.x = NAN;
    assert(!zh_evaluate(&r,&s));
    x[1].x = DBL_MAX;
    assert(!zh_init(&r,x,2,1,1,1));
    x[1] = x[0];
    assert(!zh_init(&r,x,2,1,1,1));
    return b;
}

int main(void)
{
    gradients(2,0);
    gradients(0,3);
    gradients(2,3);
    geometry();
    curly();
    reversal_sweep();
    beam();
    unwind();
    printf("%016" PRIx64 "\n",guards());
    return 0;
}
