/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zsphfluid/zsphfluid.h"
#undef NDEBUG
#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

static uint64_t digest = UINT64_C(14695981039346656037);

static void record(double x)
{
    assert(isfinite(x) && fabs(x) < 1e9);
    digest ^= (uint64_t)(int64_t)round(x*1e6);
    digest *= UINT64_C(1099511628211);
}

static zs_vec diff(zs_vec a, zs_vec b)
{
    return (zs_vec){a.x-b.x,a.y-b.y,a.z-b.z};
}

static double dot(zs_vec a, zs_vec b)
{
    return a.x*b.x+a.y*b.y+a.z*b.z;
}

static void kernel(void)
{
    double h = 1.3, dx = h/32, sum = 0;
    for (int i = -32; i < 32; ++i)
        for (int j = -32; j < 32; ++j)
            for (int k = -32; k < 32; ++k) {
                zs_vec x = {i+0.5,j+0.5,k+0.5};
                sum += zs_kernel(dx*sqrt(dot(x,x)),h)*dx*dx*dx;
            }
    assert(fabs(sum-1) < 1e-3);
    record(sum);
    for (int i = 1; i <= 100; ++i) {
        double r = h*i/100, eps = 1e-6;
        double fd = (zs_kernel(r+eps,h)-zs_kernel(r-eps,h))/(2*eps);
        zs_vec g = zs_gradient((zs_vec){0.6*r,0,-0.8*r},h);
        assert(fabs(0.6*g.x-0.8*g.z-fd) < 1e-7);
        assert(fabs(0.8*g.x+0.6*g.z) < 1e-12 && g.y == 0);
        record(g.x);
    }
    assert(zs_kernel(h,h) == 0 && zs_gradient((zs_vec){0},h).z == 0);
}

static zs_fluid fluid(zs_particle *p, zs_work *w, size_t n)
{
    return (zs_fluid){.p=p,.w=w,.n=n,.h=1,.mass=1,.rho0=6,
                      .box={8,8,8},.gravity={0,-9.81,0}};
}

static void grid(void)
{
    enum { N = 157 };
    zs_particle p[N] = {0};
    zs_work w[N];
    zs_fluid f = fluid(p,w,N);
    for (int i = 0; i < N; ++i)
        p[i].x = (zs_vec){(i*43%101)/25.,(i*37%103)/25.,(i*71%107)/25.};
    p[1].x = (zs_vec){1,0,0};
    p[2].x = p[0].x;
    assert(zs_build(f));
    for (size_t i = 0; i < N; ++i) {
        size_t ids[N], count = zs_neighbors(f,i,ids,N);
        bool seen[N] = {0};
        assert(count < N);
        for (size_t k = 0; k < count; ++k) {
            assert(ids[k] < N && !seen[ids[k]]);
            seen[ids[k]] = true;
        }
        for (size_t j = 0; j < N; ++j) {
            zs_vec d = diff(p[i].x,p[j].x);
            assert(seen[j] == (i != j && dot(d,d) < f.h*f.h));
        }
        record((double)count);
    }
}

static double residual(zs_fluid f)
{
    double worst = 0;
    for (size_t i = 0; i < f.n; ++i) {
        double rate = 0;
        for (size_t j = 0; j < f.n; ++j) {
            zs_vec d = diff(f.p[i].x,f.p[j].x);
            zs_vec v = diff(f.p[i].v,f.p[j].v);
            rate += f.mass*dot(v,zs_gradient(d,f.h))/f.rho0;
        }
        if (fabs(rate) > worst) worst = fabs(rate);
    }
    return worst;
}

static zs_fluid cube(zs_particle *p, zs_work *w)
{
    zs_fluid f = fluid(p,w,8);
    for (unsigned i = 0; i < 8; ++i) {
        p[i].x = (zs_vec){2+0.5*(i&1),0.25+0.5*(i>>1&1),2+0.5*(i>>2)};
        p[i].v = (zs_vec){i&1 ? -0.3 : 0.3,0,i>>2 ? 0.1 : -0.1};
    }
    f.rho0 = zs_kernel(0,1)+3*zs_kernel(0.5,1)+
             3*zs_kernel(sqrt(0.5),1)+zs_kernel(sqrt(0.75),1);
    return f;
}

static void settling(void)
{
    zs_particle p[8];
    zs_work w[8];
    zs_fluid f = cube(p,w);
    assert(residual(f) > 0.1);
    assert(zs_project(f) && residual(f) < 1e-3);
    f.viscosity = 0.4;
    f.xsph = 0.08;
    for (int frame = 0; frame < 100; ++frame) {
        assert(zs_step(f,0.005));
        assert(residual(f) < 1e-3);
        for (int i = 0; i < 8; ++i) {
            assert(fabs(w[i].density/f.rho0-1) < 0.01);
            record(w[i].density);
        }
    }
    assert(p[0].x.y < 1e-4 && fabs(p[0].v.y) < 1e-3);
}

static zs_vec momentum(zs_fluid f)
{
    zs_vec total = {0};
    for (size_t i = 0; i < f.n; ++i) {
        total.x += f.mass*f.p[i].v.x;
        total.y += f.mass*f.p[i].v.y;
        total.z += f.mass*f.p[i].v.z;
    }
    return total;
}

static void drop(void)
{
    zs_particle p[8];
    zs_work w[8];
    zs_fluid f = cube(p,w);
    f.xsph = 0.1;
    f.viscosity = 0.2;
    f.cohesion = 0.1;
    zs_vec expected = momentum(f);
    for (int k = 0; k < 20; ++k) {
        assert(zs_step(f,0.005) && f.n == 8);
        expected.y += 8*f.mass*f.gravity.y*0.005;
        zs_vec error = diff(momentum(f),expected);
        assert(dot(error,error) < 1e-20);
        for (int i = 0; i < 8; ++i) {
            assert(p[i].x.y > 0);
            record(p[i].x.x);
            record(p[i].v.y);
        }
    }
}

static void guards(void)
{
    zs_particle p[2] = {{{1,1,1},{2,-10,0}},{{6,6,6},{0,0,0}}};
    zs_work w[2];
    zs_fluid f = fluid(p,w,2), bad = f;
    f.gravity.y = 0;
    assert(zs_step(f,0.25));
    assert(p[0].x.y == 0 && p[0].v.y == 0 && p[0].v.x == 2);
    assert(fabs(p[0].x.x-1.5) < 1e-12);
    assert(zs_neighbors(f,0,&w[0].head,1) == SIZE_MAX);
    assert(zs_neighbors(f,0,NULL,1) == SIZE_MAX);
    bad.p = NULL;
    assert(!zs_step(bad,1));
    bad = f;
    bad.w = (zs_work *)(void *)p;
    assert(!zs_build(bad));
    bad = f;
    bad.n = SIZE_MAX;
    assert(!zs_project(bad));
    bad = f;
    bad.h = DBL_MIN;
    assert(!zs_build(bad));
    assert(!zs_step(f,NAN) && !zs_step(f,DBL_MAX));
    p[1].v.x = NAN;
    assert(!zs_step(f,1));
    p[1].v.x = 0;
    p[1].x.z = DBL_MAX;
    assert(!zs_build(f));
}

static void compression(void)
{
    zs_particle p[2] = {{{2,2,2},{0,0,0}},{{2.1,2,2},{0,0,0}}};
    zs_work w[2];
    zs_fluid f = fluid(p,w,2);
    f.gravity.y = 0;
    f.rho0 = 3.35;
    assert(zs_build(f) && w[0].density > 1.9*f.rho0);
    assert(zs_step(f,1));
    assert(w[0].density <= 1.000001*f.rho0);
    assert(fabs(p[0].x.x+p[1].x.x-4.1) < 1e-12);
    assert(fabs(p[0].v.x) <= 0.2 && fabs(p[1].v.x) <= 0.2);
    record(p[1].x.x);
    f.n = 1;
    f.rho0 = zs_kernel(0,1)/1.0000005;
    p[0].v = (zs_vec){0};
    assert(zs_step(f,0.001));
    assert(p[0].v.x == 0);
}

int main(void)
{
    kernel();
    grid();
    settling();
    drop();
    compression();
    guards();
    printf("%016" PRIx64 "\n",digest);
    return 0;
}
