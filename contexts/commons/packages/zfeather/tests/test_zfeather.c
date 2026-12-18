/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zfeather/zfeather.h"
#undef NDEBUG
#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

static uint64_t digest = UINT64_C(14695981039346656037);

static void record(double value)
{
    uint64_t bits = (uint64_t)llround(value*1e6);
    for (int i = 0; i < 8; ++i) {
        digest = (digest ^ (uint8_t)bits)*UINT64_C(1099511628211);
        bits >>= 8;
    }
}

static const zf_body rod = {
    .parent = -1, .joint = ZF_REVOLUTE, .axis = {{0,0,1}},
    .rotation = {{{1,0,0},{0,1,0},{0,0,1}}},
    .mass = 1, .center = {{0,-0.5,0}},
    .inertia = {{{1./12,0,0},{0,0.001,0},{0,0,1./12}}}
};

typedef struct { double x[4]; } state;

/* Absolute angles from the downward vertical. */
static double energy(size_t n, state y)
{
    double a = y.x[0], b = a+y.x[1], u = y.x[2], v = u+y.x[3];
    double e = u*u/6 - 4.905*cos(a);
    if (n == 2)
        e += u*u/2 + v*v/6 + u*v*cos(a-b)/2 - 9.81*(cos(a)+cos(b)/2);
    return e;
}

static state slope(const zf_model *m, state y)
{
    double zero[2] = {0}, acc[2] = {0};
    assert(zf_aba(m,y.x,y.x+2,zero,acc,2));
    double a = y.x[0], b = a+y.x[1], u = y.x[2], v = u+y.x[3];
    double first = -1.5*9.81*sin(a), second = 0;
    if (m->n == 2) {
        double h = cos(a-b)/2, s = sin(a-b)/2;
        double f = -1.5*9.81*sin(a)-s*v*v, g = -4.905*sin(b)+s*u*u;
        double det = 4./9-h*h;
        first = (f/3-h*g)/det;
        second = (4*g/3-h*f)/det-first;
    }
    assert(fabs(acc[0]-first) < 1e-11);
    assert(fabs(acc[1]-second) < 1e-11);
    return (state){{u,y.x[3],acc[0],acc[1]}};
}

static state step(state y, double h, state k)
{
    for (int i = 0; i < 4; ++i) y.x[i] += h*k.x[i];
    return y;
}

static void swing(size_t n)
{
    zf_body bodies[] = {rod,rod};
    bodies[1].parent = 0;
    bodies[1].offset.v[1] = -1;
    zf_work w[2];
    zf_model m = {n,bodies,{{0,-9.81,0}},w,2};
    state y = {{0.85,n == 2 ? -0.52 : 0,0.3,n == 2 ? 0.17 : 0}};
    double initial = energy(n,y), dt = 0.001;
    for (int i = 0; i < 5000; ++i) {
        state a = slope(&m,y);
        state b = slope(&m,step(y,dt/2,a));
        state c = slope(&m,step(y,dt/2,b));
        state d = slope(&m,step(y,dt,c));
        for (int j = 0; j < 4; ++j)
            y.x[j] += dt/6*(a.x[j]+2*b.x[j]+2*c.x[j]+d.x[j]);
        assert(fabs(energy(n,y)-initial) < 1e-7);
    }
    for (int j = 0; j < 4; ++j) record(y.x[j]);
}

static void cholesky(const double *a, double *b)
{
    double l[6][6] = {0};
    for (int i = 0; i < 6; ++i) {
        for (int j = 0; j <= i; ++j) {
            double d = a[6*i+j];
            for (int k = 0; k < j; ++k) d -= l[i][k]*l[j][k];
            if (i == j) {
                assert(d > 0);
                l[i][i] = sqrt(d);
            } else {
                l[i][j] = d/l[j][j];
                b[i] -= l[i][j]*b[j];
            }
        }
        b[i] /= l[i][i];
    }
    for (int i = 5; i >= 0; --i) {
        for (int j = i+1; j < 6; ++j) b[i] -= l[j][i]*b[j];
        b[i] /= l[i][i];
    }
}

static void tree(void)
{
    int parents[] = {3,0,3,-1,2,0};
    zf_body bodies[6];
    for (int i = 0; i < 6; ++i) {
        bodies[i] = rod;
        bodies[i].parent = parents[i];
        bodies[i].mass += i*0.2;
        bodies[i].offset = (zf_vec){{0.2,-0.1*i,0.4}};
        bodies[i].center = (zf_vec){{0.15,0.24,-0.12}};
        bodies[i].axis = (zf_vec){{0.6,0,0.8}};
        bodies[i].inertia = (zf_mat){{{0.4,0.02,0},{0.02,0.5,0},{0,0,0.35}}};
    }
    bodies[0].rotation = (zf_mat){{{0,1,0},{0,0,1},{1,0,0}}};
    bodies[2].axis = (zf_vec){{0,1,0}};
    bodies[0].joint = bodies[4].joint = ZF_PRISMATIC;
    zf_work w[6];
    zf_model m = {6,bodies,{{0.4,-9.8,0.1}},w,6};
    double q[] = {0.3,-0.2,0.6,1.2,-0.13,-0.7};
    double v[] = {-0.3,1.3,-0.4,0.5,0.7,-1.2};
    double tau[] = {1,2,-3,4,-5,6}, zero[6] = {0};
    double a[6], recovered[6], bias[6], h[36], rhs[6];
    assert(zf_aba(&m,q,v,tau,a,6));
    assert(zf_rnea(&m,q,v,a,recovered,6));
    assert(zf_rnea(&m,q,v,zero,bias,6));
    assert(zf_crba(&m,q,h,36));
    for (int i = 0; i < 6; ++i) {
        assert(fabs(recovered[i]-tau[i]) < 1e-11);
        double t = bias[i];
        for (int j = 0; j < 6; ++j) {
            assert(fabs(h[6*i+j]-h[6*j+i]) < 1e-13);
            t += h[6*i+j]*a[j];
            record(h[6*i+j]);
        }
        assert(fabs(t-tau[i]) < 1e-11);
        rhs[i] = tau[i]-bias[i];
    }
    cholesky(h,rhs);
    for (int i = 0; i < 6; ++i) {
        assert(fabs(rhs[i]-a[i]) < 1e-11);
        record(a[i]);
    }
}

static void guards(void)
{
    zf_body b[] = {rod,rod};
    zf_work w[2];
    zf_model m = {2,b,{{0}},w,2};
    double q[3] = {0}, z[2] = {0}, out[4];
    assert(!zf_aba(NULL,q,z,z,out,2));
    assert(!zf_rnea(&m,q,NULL,z,out,2));
    assert(!zf_crba(&m,q,NULL,4));
    assert(!zf_crba(&m,q,out,3));
    assert(!zf_aba(&m,q,z,z,q+1,2));
    assert(!zf_rnea(&m,q,z,z,&w[0].drive,2));
    m.capacity = 1;
    assert(!zf_aba(&m,q,z,z,out,2));
    m.capacity = 2;
    b[0].parent = 1;
    b[1].parent = 0;
    assert(!zf_crba(&m,q,out,4));
    b[0] = rod;
    b[0].mass = 0;
    assert(!zf_rnea(&m,q,z,z,out,2));
    b[0] = rod;
    b[0].inertia.a[0][0] = 0;
    assert(!zf_aba(&m,q,z,z,out,2));
    b[0] = rod;
    q[1] = NAN;
    assert(!zf_crba(&m,q,out,4));
    q[1] = DBL_MAX;
    assert(!zf_aba(&m,z,q,z,out,2));
    b[0].center.v[0] = DBL_MAX;
    assert(!zf_crba(&m,z,out,4));
    m.n = m.capacity = SIZE_MAX;
    assert(!zf_aba(&m,z,z,z,out,2));
    assert(!zf_crba(&m,z,out,SIZE_MAX));
}

static double pair(zf_spatial a, zf_spatial b)
{
    double d = 0;
    for (int i = 0; i < 6; ++i) d += a.v[i]*b.v[i];
    return d;
}

static void spatial(void)
{
    zf_spatial v = {{0,0,2,1,0,0}}, f = {{2,3,4,-1,5,2}};
    zf_spatial u = {{1,2,3,4,5,6}};
    zf_matrix x = zf_transform(rod.rotation,(zf_vec){{3,0,0}});
    zf_spatial child = zf_apply(x,v);
    assert(child.v[3] == 1 && child.v[4] == 6);
    assert(pair(child,f) == pair(v,zf_pull(x,f)));
    assert(pair(zf_cross(v,u),f) == -pair(u,zf_cross_force(v,f)));
    zf_matrix h = zf_inertia(1,rod.center,rod.inertia);
    zf_spatial momentum = zf_apply(h,v);
    assert(momentum.v[3] == 2);
    assert(fabs(momentum.v[2]-7./6) < 1e-14);
    zf_matrix parent = zf_congruence(x,h);
    assert(fabs(pair(child,zf_apply(h,child))-pair(v,zf_apply(parent,v))) < 1e-13);
}

static void slider(void)
{
    zf_body b = rod;
    b.rotation = (zf_mat){{{0,1,0},{0,0,1},{1,0,0}}};
    b.joint = ZF_PRISMATIC;
    b.mass = 2;
    zf_work w;
    zf_model m = {1,&b,{{-4,2,1}},&w,1};
    double q = 0.75, v = 3, force = 6, a;
    assert(zf_aba(&m,&q,&v,&force,&a,1));
    assert(fabs(a+1) < 1e-13);
    assert(w.x.a[3][2] == 0.75);
    record(a);
}

int main(void)
{
    spatial();
    slider();
    swing(1);
    swing(2);
    tree();
    guards();
    printf("%016" PRIx64 "\n",digest);
    return 0;
}
