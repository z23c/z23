/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zkinematics/zkinematics.h"
#undef NDEBUG
#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

static uint64_t digest = UINT64_C(14695981039346656037);
static const zk_vec tip = {1,0,0}, all = {1,1,1};

static void record(double x)
{
    assert(isfinite(x) && fabs(x) < 1e6);
    digest = (digest ^ (uint64_t)llround(x*1e6))*UINT64_C(1099511628211);
}

static zk_vec diff(zk_vec a, zk_vec b, double h)
{
    return (zk_vec){(a.x-b.x)/h, (a.y-b.y)/h, (a.z-b.z)/h};
}

static double distance(zk_vec a, zk_vec b)
{
    zk_vec d = diff(a,b,1);
    return hypot(hypot(d.x,d.y),d.z);
}

static zk_vec cross(zk_vec a, zk_vec b)
{
    return (zk_vec){a.y*b.z-a.z*b.y, a.z*b.x-a.x*b.z, a.x*b.y-a.y*b.x};
}

static zk_joint link_joint(int parent, int dof, zk_vec offset, zk_vec axis)
{
    zk_joint j = {.parent=parent, .dof=dof, .offset=offset, .axis=axis,
                  .centroid={.4,.1,-.2}, .mass=parent+2};
    for (int k = 0; k < dof; ++k) j.angle[k] = (zk_angle){0,-3,3,0};
    return j;
}

static zk_body arm(void)
{
    zk_body b = {.count=3};
    b.joint[0] = link_joint(-1,3,(zk_vec){0},all);
    b.joint[1] = link_joint(0,1,tip,(zk_vec){0,0,1});
    b.joint[2] = link_joint(1,1,tip,tip);
    b.joint[1].angle[0].q = .7;
    return b;
}

static zk_vec position(const zk_body *b, int i)
{
    zk_jacobian m;
    assert(zk_measure(b,i,tip,&m));
    return m.point;
}

static void column(zk_body *b, int i, double *q, const zk_jacobian *m, int n)
{
    const double h = 5e-6, saved = *q;
    zk_pose plus, minus;
    *q = saved+h;
    assert(zk_forward(b,&plus));
    zk_vec a = position(b,i);
    *q = saved-h;
    assert(zk_forward(b,&minus));
    zk_vec d = diff(a,position(b,i),2*h);
    *q = saved;
    assert(distance(d,m->linear[n]) < 1e-8);
    record(d.y);
    if (i == ZK_COM) return;
    zk_pose base;
    assert(zk_forward(b,&base));
    for (int k = 0; k < 3; ++k) {
        zk_vec v = diff(plus.frame[i].rotation.column[k],
                        minus.frame[i].rotation.column[k],2*h);
        zk_vec w = cross(m->angular[n],base.frame[i].rotation.column[k]);
        assert(distance(v,w) < 1e-8);
    }
}

static void derivatives(void)
{
    zk_body b = arm();
    b.joint[2].axis = (zk_vec){1,2,-3};
    b.joint[3] = link_joint(0,3,(zk_vec){-.2,.5,.6},all);
    b.joint[4] = link_joint(3,1,(zk_vec){.3,.4,-.1},all);
    for (int i = 0; i < 5; ++i)
        for (int k = 0; k < b.joint[i].dof; ++k)
            b.joint[i].angle[k].q = .17*(1+i)-.32*k;
    for (; b.count <= 5; b.count += 2)
        for (int i = ZK_COM; i < b.count; ++i) {
            zk_jacobian m;
            assert(zk_measure(&b,i,tip,&m));
            int n = 0;
            for (int j = 0; j < b.count; ++j)
                for (int k = 0; k < b.joint[j].dof; ++k)
                    column(&b,i,&b.joint[j].angle[k].q,&m,n++);
            assert(m.dof == n);
        }
}

static zk_goals reach(zk_vec target)
{
    return (zk_goals){.count=1, .damping=.01, .max_step=.12,
                      .task={{2,{1,0,0},target,{1,1,1}}}};
}

static void iterate(zk_body *b, const zk_goals *g, int times)
{
    for (int t = 0; t < times; ++t) {
        zk_body old = *b;
        assert(zk_step(b,g));
        for (int i = 0; i < b->count; ++i)
            for (int k = 0; k < b->joint[i].dof; ++k) {
                zk_angle a = b->joint[i].angle[k];
                assert(a.min <= a.q && a.q <= a.max);
                assert(fabs(a.q-old.joint[i].angle[k].q) <= g->max_step+1e-14);
            }
    }
}

static void targets(void)
{
    zk_body b = arm();
    zk_goals g = reach((zk_vec){1.6,.8,1.1});
    iterate(&b,&g,50);
    assert(distance(position(&b,2),g.task[0].target) < 1e-7);
    record(b.joint[1].angle[0].q);
    g.task[0].target = (zk_vec){.3,-1.5,1.3};
    iterate(&b,&g,70);
    assert(distance(position(&b,2),g.task[0].target) < 1e-7);
    b = arm();
    b.joint[1].angle[0].q = 0;
    g = reach((zk_vec){4,0,0});
    iterate(&b,&g,30);
    assert(distance(position(&b,2),(zk_vec){3,0,0}) == 0);
    g.task[0].target.y = 1e-9;
    g.damping = .8;
    iterate(&b,&g,50);
    assert(distance(position(&b,2),(zk_vec){3,0,0}) < 1e-8);
}

static void limits(void)
{
    zk_body b = arm();
    b.count = 1;
    b.joint[0].angle[2] = (zk_angle){0,-.1,.1,0};
    zk_goals g = reach((zk_vec){0,1,0});
    g.task[0].joint = 0;
    iterate(&b,&g,10);
    assert(b.joint[0].angle[2].q == .1);
    g.task[0].target.y = -1;
    iterate(&b,&g,10);
    assert(b.joint[0].angle[2].q == -.1);
    b.joint[0] = link_joint(-1,1,(zk_vec){0},(zk_vec){0,0,1});
    g.count = 2;
    g.damping = 1e-12;
    g.task[0] = (zk_task){0,{0,-.1,0},{.005,0,0},tip};
    g.task[1] = g.task[0];
    iterate(&b,&g,1);
    assert(fabs(b.joint[0].angle[0].q-.05) < 1e-12);
    b.joint[0].angle[0].q = 0;
    g.task[0].target.x = 1;
    g.max_step = DBL_TRUE_MIN;
    iterate(&b,&g,1);
    assert(b.joint[0].angle[0].q == DBL_TRUE_MIN);
}

static double posture(const zk_body *b)
{
    double sum = 0;
    for (int i = 0; i < b->count; ++i)
        for (int k = 0; k < b->joint[i].dof; ++k) {
            zk_angle a = b->joint[i].angle[k];
            sum += (a.q-a.rest)*(a.q-a.rest);
        }
    return sum;
}

static void redundant(void)
{
    zk_body b = arm();
    b.joint[0].angle[0].q = .8;
    b.joint[2].angle[0].q = .5;
    double initial = posture(&b);
    zk_goals g = reach(position(&b,2));
    g.posture = .001;
    g.damping = .0001;
    for (int i = 0; i < 5000; ++i) {
        iterate(&b,&g,1);
        assert(distance(position(&b,2),g.task[0].target) < 1e-6);
    }
    assert(posture(&b) < .7*initial);
    assert(distance(position(&b,2),g.task[0].target) < 1e-6);
    record(posture(&b));
}

static void balance(void)
{
    zk_body b = arm();
    b.count = 6;
    b.joint[3] = link_joint(0,3,(zk_vec){-1.5,-1,0},all);
    b.joint[4] = link_joint(0,3,(zk_vec){.5,-1,0},all);
    b.joint[5] = link_joint(0,3,(zk_vec){0,.5,0},all);
    b.joint[5].centroid = (zk_vec){0,1,0};
    zk_goals g = reach(position(&b,2));
    g.count = 4;
    for (int i = 1; i <= 2; ++i)
        g.task[i] = (zk_task){i+2,tip,position(&b,i+2),{10,10,10}};
    zk_body goal = b;
    goal.joint[1].angle[0].q += .15;
    goal.joint[5].angle[0].q += .2;
    g.task[0].target = position(&goal,2);
    zk_vec com = position(&goal,ZK_COM), start = position(&b,ZK_COM);
    assert(hypot(start.x-com.x,start.z-com.z) > .01);
    assert(com.x > -.5 && com.x < 1.5 && fabs(com.z) < .3);
    g.task[3] = (zk_task){ZK_COM,{0,0,0},com,{2,0,2}};
    iterate(&b,&g,100);
    for (int i = 0; i < 3; ++i)
        assert(distance(position(&b,i+2),g.task[i].target) < 1e-6);
    zk_vec end = position(&b,ZK_COM);
    assert(hypot(end.x-com.x,end.z-com.z) < 1e-6);
    record(end.z);
}

static void guards(void)
{
    zk_body b = arm(), saved;
    memcpy(&saved,&b,sizeof b);
    zk_goals g = reach(all);
    zk_pose p;
    zk_jacobian m;
    assert(!zk_forward(NULL,&p) && !zk_forward(&b,NULL));
    assert(!zk_measure(&b,3,tip,&m) && !zk_measure(&b,0,tip,NULL));
    assert(!zk_step(&b,NULL) && !zk_step(NULL,&g));
    assert(!zk_forward(&b,(void *)&b) && !zk_step(&b,(void *)&b));
    assert(!zk_measure(&b,1,tip,(void *)&b.joint[1]));
    g.count = ZK_TASKS+1;
    assert(!zk_step(&b,&g));
    g.count = 1;
    g.task[0].target.z = NAN;
    assert(!zk_step(&b,&g));
    g.task[0].target.z = DBL_MAX;
    assert(!zk_step(&b,&g));
    assert(memcmp(&saved,&b,sizeof b) == 0);
}

static void invalid_body(void)
{
    zk_body b = arm(), saved = b;
    zk_pose p;
    b.count = ZK_JOINTS+1;
    assert(!zk_forward(&b,&p));
    b = saved;
    b.joint[1].parent = 1;
    assert(!zk_forward(&b,&p));
    b = saved;
    b.joint[0].angle[0].q = NAN;
    assert(!zk_forward(&b,&p));
    b = saved;
    b.joint[0].mass = DBL_MAX;
    assert(!zk_forward(&b,&p));
}

int main(void)
{
    derivatives();
    targets();
    limits();
    redundant();
    balance();
    guards();
    invalid_body();
    printf("%016" PRIx64 "\n",digest);
    return 0;
}
