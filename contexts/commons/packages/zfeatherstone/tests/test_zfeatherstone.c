/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zfeatherstone/zfeatherstone.h"
#undef NDEBUG
#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

static uint64_t digest = UINT64_C(14695981039346656037);
static zf_work w;

static void check(double x, double expected)
{
    assert(fabs(x-expected) < 1e-10);
    uint64_t bits = (uint64_t)llround(x*1e7);
    for (int i = 0; i < 8; ++i) {
        digest = (digest ^ (uint8_t)bits)*UINT64_C(1099511628211);
        bits >>= 8;
    }
}

static zf_model pendulum(void)
{
    zf_body rod = {.parent=-1, .kind=ZF_REVOLUTE, .axis={{0,0,1}},
        .mass=1, .com={{0,-0.5,0}}, .moments={{1./12,0.01,1./12}}};
    zf_model m = {.count=2, .gravity={{0,-9.81,0}}, .body={rod,rod}};
    m.body[1].parent = 0;
    m.body[1].offset.x[1] = -1;
    return m;
}

/* Absolute angles are a and a+b, measured from downward vertical. */
static double energy(zf_state s)
{
    double a = s.q.x[0], b = s.q.x[1], u = s.qd.x[0], v = u+s.qd.x[1];
    return (4*u*u+v*v)/6 + 0.5*u*v*cos(b) - 4.905*(3*cos(a)+cos(a+b));
}

static void analytical(zf_model *m, zf_state s)
{
    zf_joints tau = {{1.2,-0.3}}, acc, recovered;
    double a = s.q.x[0], b = s.q.x[1], u = s.qd.x[0], v = s.qd.x[1];
    double h = 5./3+cos(b), k = 1./3+0.5*cos(b), d = h/3-k*k;
    double f = tau.x[0]+0.5*sin(b)*v*(2*u+v)-4.905*(3*sin(a)+sin(a+b));
    double g = tau.x[1]-0.5*sin(b)*u*u-4.905*sin(a+b);
    assert(zf_aba(m,&s,&tau,&w,&acc));
    check(acc.x[0],(f/3-k*g)/d);
    check(acc.x[1],(h*g-k*f)/d);
    assert(zf_rnea(m,&s,&acc,&w,&recovered));
    for (int i = 0; i < 2; ++i) check(recovered.x[i],tau.x[i]);
}

static void trajectory(void)
{
    zf_model m = pendulum();
    zf_state s = {.q={{1.2,-0.7}}, .qd={{0.4,-0.8}}}, next;
    zf_joints zero = {};
    double initial = energy(s);
    for (int i = 0; i < 2500; ++i) {
        if (i%50 == 0) analytical(&m,s);
        assert(zf_rk4(&m,&s,&zero,0.002,&w,&next));
        s = next;
        assert(fabs((energy(s)-initial)/initial) < 1e-6);
    }
}

static void mass_test(zf_model m, zf_state s, int n)
{
    m.gravity = (zf_vec){};
    s.qd = (zf_joints){};
    zf_mass h, l = {};
    assert(zf_crba(&m,&s,&w,&h));
    for (int i = 0; i < n; ++i) {
        for (int j = 0; j <= i; ++j) {
            assert(h.h[i][j] == h.h[j][i]);
            double t = h.h[i][j];
            for (int k = 0; k < j; ++k) t -= l.h[i][k]*l.h[j][k];
            if (i == j) assert(t > 0);
            l.h[i][j] = i == j ? sqrt(t) : t/l.h[j][j];
        }
        zf_joints e = {}, acc, col;
        e.x[i] = 1;
        assert(zf_aba(&m,&s,&e,&w,&acc));
        assert(zf_rnea(&m,&s,&e,&w,&col));
        for (int j = 0; j < n; ++j) {
            check(col.x[j],h.h[j][i]);
            double sum = 0;
            for (int k = 0; k < n; ++k) sum += h.h[j][k]*acc.x[k];
            check(sum,e.x[j]);
        }
    }
}

static void branches(void)
{
    zf_model m = pendulum();
    m.count = 4;
    m.body[2] = m.body[1];
    m.body[2].kind = ZF_FIXED;
    m.body[3] = m.body[1];
    m.body[3].parent = 2;
    m.body[3].kind = ZF_PRISMATIC;
    m.body[3].axis = (zf_vec){{1,0,0}};
    zf_state s = {.q={{acos(-1)/2,0.6,0.4}}, .qd={{1,0.2,2}}};
    assert(zf_fk(&m,&s,&w));
    zf_spatial v = zf_apply(w.link[3].world,(zf_spatial){{0,0,1,0,0,0}});
    check(v.x[3],2);
    check(v.x[4],0.4);
    check(w.link[3].v.x[3],4);
    check(w.link[3].v.x[4],0.4);
    mass_test(m,s,3);
    zf_body *b = &m.body[3];
    zf_joints tau = {{1,-0.2,0.3}}, acc, original, recovered;
    assert(zf_aba(&m,&s,&tau,&w,&acc));
    assert(zf_rnea(&m,&s,&acc,&w,&original));
    b->kp = 3;
    b->kd = 2;
    b->lower = -0.1;
    b->upper = 0.1;
    b->stiffness = 10;
    b->damping = 0.5;
    assert(zf_rnea(&m,&s,&acc,&w,&recovered));
    check(recovered.x[2]-original.x[2],9.2);
    assert(zf_aba(&m,&s,&tau,&w,&acc));
    assert(zf_rnea(&m,&s,&acc,&w,&recovered));
    for (int i = 0; i < 3; ++i) check(recovered.x[i],tau.x[i]);
    m.body[1].axis = (zf_vec){{0.6,0,0.8}};
    s.q.x[2] = -0.3;
    s.qd.x[2] = -1;
    assert(zf_aba(&m,&s,&tau,&w,&acc));
    assert(zf_rnea(&m,&s,&acc,&w,&recovered));
    for (int i = 0; i < 3; ++i) check(recovered.x[i],tau.x[i]);
}

static void rejection(void)
{
    zf_model m = pendulum();
    zf_state s = {}, next = {};
    zf_joints tau = {}, out = {{7}};
    assert(!zf_fk(NULL,&s,&w));
    assert(!zf_aba(&m,&s,&tau,&w,&tau));
    assert(!zf_rnea(&m,&s,&tau,&w,&s.q));
    assert(!zf_rk4(&m,&s,&tau,0.01,&w,&s));
    assert(!zf_rk4(&m,&s,&tau,-1,&w,&next));
    m.count = SIZE_MAX;
    assert(!zf_fk(&m,&s,&w));
    m.count = 2;
    m.body[1].parent = 1;
    assert(!zf_fk(&m,&s,&w));
    m.body[1].parent = 0;
    m.body[1].mass = -1;
    assert(!zf_fk(&m,&s,&w));
    m = pendulum();
    s.q.x[1] = NAN;
    assert(!zf_fk(&m,&s,&w));
    s.q.x[1] = 0;
    tau.x[1] = DBL_MAX;
    assert(!zf_aba(&m,&s,&tau,&w,&out));
    assert(out.x[0] == 7);
    tau.x[1] = 1;
    assert(!zf_rk4(&m,&s,&tau,DBL_MAX,&w,&next));
    m.body[1].com.x[0] = DBL_MAX;
    assert(!zf_fk(&m,&s,&w));
}

int main(void)
{
    trajectory();
    mass_test(pendulum(),(zf_state){.q={{0.7,-0.9}}},2);
    branches();
    rejection();
    printf("%016" PRIx64 "\n",digest);
    return 0;
}
