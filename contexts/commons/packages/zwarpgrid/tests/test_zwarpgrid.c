/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zwarpgrid/zwarpgrid.h"
#undef NDEBUG
#include <assert.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

static zw_mesh m;
static zw_spline s;
static uint64_t digest = UINT64_C(14695981039346656037);
static const zw_point square[] = {{{0,0}},{{1,0}},{{1,1}},{{0,1}}};
static const zw_face faces[] = {{{0,1,2}},{{0,2,3}}};

static void record(double x)
{
    uint64_t bits = (uint64_t)llround(x*1e7);
    for (int i = 0; i < 8; ++i) {
        digest = (digest ^ (bits & 255)) * UINT64_C(1099511628211);
        bits >>= 8;
    }
}

static double dist(zw_point a, zw_point b)
{
    return hypot(hypot(a.v[0]-b.v[0],a.v[1]-b.v[1]),a.v[2]-b.v[2]);
}

static double det(zw_matrix r)
{
    double sum = 0;
    for (int i = 0; i < 3; ++i) {
        int j = (i+1)%3, k = (i+2)%3;
        sum += r.a[0][i]*(r.a[1][j]*r.a[2][k]-r.a[1][k]*r.a[2][j]);
    }
    return sum;
}

static zw_point rigid(zw_point p, int d)
{
    double x = p.v[0], y = p.v[1], z = p.v[2];
    if (d == 2) return (zw_point){{3-0.8*x-0.6*y,2+0.6*x-0.8*y}};
    return (zw_point){{3+z,2+x,-1+y}};
}

static void invariance(int d, zw_mode mode)
{
    zw_point p[] = {{{0,0}},{{1,0}},{{1,1}},{{0,1}},{{0.5,0.5}}};
    if (d == 3) p[4].v[2] = 0.6;
    zw_face f[] = {{{0,1,4}},{{1,2,4}},{{2,3,4}},{{3,0,4}}};
    zw_handle h[3];
    for (size_t i = 0; i < 3; ++i) h[i] = (zw_handle){i,rigid(p[i],d)};
    assert(zw_init(&m,d,5,p,4,f,mode,3,h));
    for (int k = 0; k < 10; ++k) assert(zw_step(&m));
    assert(m.energy >= 0 && m.energy < 1e-12);
    for (int i = 0; i < 5; ++i) {
        assert(dist(m.position[i],rigid(p[i],d)) < 1e-9);
        assert(fabs(det(m.rotation[i])-1) < 1e-12);
        for (int j = 0; j < d; ++j) record(m.position[i].v[j]);
    }
}

static double distortion(const zw_point *p)
{
    double sum = 0;
    for (size_t k = 0; k < m.edges; ++k) {
        zw_edge e = m.edge[k];
        double dif = dist(p[e.i],p[e.j])-dist(m.rest[e.i],m.rest[e.j]);
        sum += dif*dif;
    }
    return sum;
}

static void smooth(zw_point *p)
{
    for (int iter = 0; iter < 500; ++iter)
        for (size_t i = 2; i < 12; ++i) {
            double x = 0, y = 0, n = 0;
            for (size_t k = 0; k < m.edges; ++k) {
                zw_edge e = m.edge[k];
                if (i != e.i && i != e.j) continue;
                zw_point q = p[i == e.i ? e.j : e.i];
                x += q.v[0];
                y += q.v[1];
                n++;
            }
            p[i] = (zw_point){{x/n,y/n}};
        }
}

static void bend(void)
{
    zw_point p[14];
    zw_face f[12];
    for (size_t i = 0; i < 14; ++i) p[i] = (zw_point){{i/2,i%2}};
    for (size_t i = 0; i < 12; ++i) f[i] = (zw_face){{i,i+1,i+2}};
    zw_handle h[] = {{0,{{0,0}}},{1,{{0,1}}},{12,{{4,4}}},{13,{{3,4}}}};
    assert(zw_init(&m,2,14,p,12,f,ZW_UNIFORM,4,h));
    double initial = m.energy;
    for (int k = 0; k < 100; ++k) {
        double old = m.energy;
        assert(zw_step(&m) && m.energy <= old);
        if (k < 10) assert(m.energy < old);
    }
    assert(m.energy < initial*0.25);
    for (int i = 0; i < 4; ++i) {
        p[h[i].index] = h[i].target;
        assert(dist(m.position[h[i].index],h[i].target) == 0);
    }
    smooth(p);
    assert(distortion(m.position) < 0.1*distortion(p));
    record(m.energy);
    record(distortion(m.position));
}

static zw_point affine(zw_point p, int d)
{
    double x = p.v[0], y = p.v[1], z = p.v[2];
    return (zw_point){{2*x-y+z+3,0.4*x+3*y-2*z-1,d == 3 ? x+y+4*z+7 : 0}};
}

static void interpolation(int d)
{
    zw_point p[] = {{{0,0}},{{2,0}},{{2,1}},{{0,1}},{{1,0.5}},{{0.3,0.7}}};
    if (d == 3) p[4].v[2] = 1;
    zw_point q[6], out, probe = {{-0.5,0.25,d == 3 ? 1.5 : 0}};
    for (int i = 0; i < 6; ++i) q[i] = affine(p[i],d);
    assert(zw_fit(&s,d,6,p,q,0));
    assert(fabs(s.energy) < 1e-12);
    assert(zw_warp(&s,&probe,&out));
    assert(dist(out,affine(probe,d)) < 1e-10);
    q[5].v[0] += 0.7;
    assert(zw_fit(&s,d,6,p,q,0) && s.energy > 0);
    double exact = s.energy;
    for (int i = 0; i < 6; ++i) {
        assert(zw_warp(&s,&p[i],&out));
        assert(dist(out,q[i]) < 1e-10);
        record(out.v[0]);
    }
    assert(zw_fit(&s,d,6,p,q,0.1));
    assert(s.energy > 0 && s.energy < exact);
    assert(zw_warp(&s,p+5,&out) && dist(out,q[5]) > 1e-5);
    record(out.v[0]);
}

static void reflection(int d)
{
    zw_point p[] = {{{0,0}},{{1,0}},{{0,2}},{{0,0,3}}};
    zw_face f[] = {{{0,1,2}},{{0,1,3}},{{0,2,3}},{{1,2,3}}};
    zw_handle h[4];
    size_t n = d+1;
    for (size_t i = 0; i < n; ++i) {
        h[i] = (zw_handle){i,p[i]};
        h[i].target.v[0] *= -1;
    }
    assert(zw_init(&m,d,n,p,d == 2 ? 1 : 4,f,ZW_UNIFORM,n,h));
    assert(zw_step(&m) && m.energy > 0);
    for (size_t i = 0; i < n; ++i) assert(fabs(det(m.rotation[i])-1) < 1e-12);
    assert(fabs(m.rotation[0].a[0][0]-1) < 1e-12);
    m.edge[0].j = n;
    assert(!zw_step(&m));
}

static void lift(void)
{
    zw_point p[] = {{{0,0}},{{1,0}},{{1,1}},{{0,1}},{{0.5,0.5}}};
    zw_face f[] = {{{0,1,4}},{{1,2,4}},{{2,3,4}},{{3,0,4}}};
    zw_handle h[] = {{0,{{0,0}}},{1,{{1,0}}},{2,{{1,1,0.7}}}};
    assert(zw_init(&m,3,5,p,4,f,ZW_COTANGENT,3,h));
    double initial = m.energy;
    for (int k = 0; k < 60; ++k) {
        double old = m.energy;
        assert(zw_step(&m) && m.energy <= old);
    }
    assert(m.energy < initial && m.position[4].v[2] > 0);
    for (int i = 0; i < 5; ++i) assert(fabs(det(m.rotation[i])-1) < 1e-12);
    record(m.position[4].v[2]);
}

static void guards(void)
{
    zw_point line[] = {{{0,0}},{{1,1}},{{2,2}},{{3,3}}}, out = {};
    assert(!zw_fit(&s,2,4,line,square,0));
    assert(!zw_fit(&s,3,4,square,square,0));
    line[3] = line[1];
    line[0].v[1] = 2;
    assert(!zw_fit(&s,2,4,line,square,1));
    assert(!zw_fit(&s,2,4,NULL,square,0));
    assert(!zw_fit(&s,2,ZW_LANDMARKS+1,square,square,0));
    assert(!zw_fit(&s,2,4,square,square,-1));
    assert(!zw_fit(&s,2,4,square,square,NAN));
    assert(!zw_fit(&s,2,4,s.center,square,0));
    assert(zw_fit(&s,2,4,square,square,0));
    assert(!zw_warp(&s,&out,&out));
    assert(!zw_warp(&s,&out,s.coeff));
    out.v[1] = INFINITY;
    assert(!zw_warp(&s,&out,line));
}

static void handles(void)
{
    zw_handle h[] = {{0,{{0,0}}},{0,{{1,1}}}};
    assert(!zw_init(&m,2,4,square,2,faces,ZW_UNIFORM,2,h));
    h[1].index = 4;
    assert(!zw_init(&m,2,4,square,2,faces,ZW_UNIFORM,2,h));
    h[1].index = 1;
    h[1].target.v[0] = NAN;
    assert(!zw_init(&m,2,4,square,2,faces,ZW_UNIFORM,2,h));
    assert(!zw_init(&m,2,4,square,2,faces,ZW_UNIFORM,0,h));
    assert(!zw_init(&m,2,4,m.rest,2,faces,ZW_UNIFORM,1,h));
    assert(!zw_init(&m,2,ZW_VERTICES+1,square,2,faces,ZW_UNIFORM,1,h));
    assert(!zw_init(&m,2,4,square,2,NULL,ZW_UNIFORM,1,h));
    assert(!zw_step(NULL));
}

int main(void)
{
    for (int d = 2; d <= 3; ++d) {
        invariance(d,ZW_UNIFORM);
        invariance(d,ZW_COTANGENT);
        interpolation(d);
        reflection(d);
    }
    bend();
    lift();
    guards();
    handles();
    printf("%016" PRIx64 "\n",digest);
    return 0;
}
