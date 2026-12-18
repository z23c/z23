/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zmgfluid/zmgfluid.h"
#undef NDEBUG
#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

enum { N = 33, C = 17*17*17, F = 3*18*17*17 };
static double w[5*C], b[C], exact[C], plain[C], u[F], orig[F];
static const zmg_buffer work = {w, 5*C}, rhs = {b,C}, vel = {u,F};

static double peak(size_t n)
{
    double p = 0;
    for (size_t i = 0; i < n; ++i) p = fmax(p, fabs(b[i]));
    return p;
}

static double gs(unsigned sweeps)
{
    double h2 = 1.0/((N-1)*(N-1));
    double p = 0;
    for (unsigned k = 0; k <= sweeps; ++k)
        for (int y = 1; y < N-1; ++y)
            for (int x = 1; x < N-1; ++x) {
                int i = x + y*N;
                double sum = plain[i-1]+plain[i+1]+plain[i-N]+plain[i+N];
                if (k < sweeps) plain[i] = (h2*b[i]+sum)/4;
                else p = fmax(p, fabs(b[i]+(sum-4*plain[i])/h2));
            }
    return p;
}

static uint64_t manufactured(void)
{
    double pi = acos(-1.0), h = 1.0/(N-1);
    zmg_grid g = {N, 2, h, ZMG_DIRICHLET};
    for (int i = 0; i < N*N; ++i) {
        exact[i] = sin(pi*(i%N)*h)*sin(pi*(i/N)*h);
        b[i] = 2*pi*pi*exact[i];
    }
    zmg_result r = zmg_solve(g, work, rhs, 12, 5e-12);
    assert(r.status == ZMG_OK && r.cycles <= 12);
    assert(r.linf < 1e-10 && r.l2 < 1e-10 && r.l2 >= r.linf);
    for (int i = 0; i < N*N; ++i) assert(fabs(w[i]-exact[i]) < h*h);
    assert(zmg_solve(g, work, rhs, 12, 5e-12).digest == r.digest);
    assert(gs(32*r.cycles) > 10*r.linf);
    assert(gs(5*32*r.cycles) > 1e-10);
    return r.digest;
}

static void neumann(void)
{
    zmg_grid g = {17, 3, 0.25, ZMG_NEUMANN};
    for (int i = 0; i < C; ++i) {
        int x = i%17, y = i/17%17, z = i/289;
        exact[i] = x + 2*y - 3*z;
        b[i] = 16*((x==16)-(x==0)+2*((y==16)-(y==0))-3*((z==16)-(z==0)));
    }
    zmg_result r = zmg_solve(g, work, rhs, 40, 1e-10);
    assert(r.status == ZMG_OK && r.linf <= 1e-10);
    double sum = 0;
    for (int i = 0; i < C; ++i) {
        sum += w[i];
        assert(fabs(w[i]-exact[i]) < 1e-9);
    }
    assert(fabs(sum/C) < 1e-12);
    b[0] += 1;
    assert(zmg_solve(g, work, rhs, 10, 1e-8).status == ZMG_INCOMPATIBLE);
}

static void radial(zmg_grid g)
{
    size_t m = zmg_faces(g)/g.dim, s = 1;
    for (size_t d = 0; d < g.dim; ++d, s *= g.n)
        for (size_t i = 0; i < m; ++i)
            u[d*m+i] = ((double)(i/s%(g.n+1))-g.n*0.5)*g.dx;
    /* Circulation around an interior square. */
    size_t i = s/2, j = i+i/g.n, k = m+i+(i/g.n/g.n)*g.n;
    u[j+1] += 2;
    u[j+g.n+2] -= 2;
    u[k+g.n] -= 2;
    u[k+g.n+1] += 2;
}

static void projection(zmg_grid g)
{
    size_t n = zmg_workspace(g)/5, m = zmg_faces(g);
    radial(g);
    memcpy(orig, u, m*sizeof(double));
    assert(zmg_divergence(g, vel, rhs) == ZMG_OK);
    double before = peak(n);
    assert(before >= 1);
    if (g.boundary == ZMG_DIRICHLET) assert(b[0] == 0 && b[n/2] == 3);
    assert(zmg_project(g, work, vel, 0, 1e-10).status == ZMG_LIMIT);
    assert(!memcmp(orig, u, m*sizeof(double)));
    zmg_result r = zmg_project(g, work, vel, 48, 1e-10);
    assert(r.status == ZMG_OK);
    assert(zmg_divergence(g, vel, rhs) == ZMG_OK);
    assert(peak(n) < before*1e-8);
    double dot = 0, old = 0, now = 0;
    for (size_t i = 0; i < m; ++i) {
        dot += (orig[i]-u[i])*u[i];
        old += orig[i]*orig[i];
        now += u[i]*u[i];
    }
    assert(now > 1 && now < old && fabs(dot) < old*1e-10);
    assert(zmg_project(g, work, vel, 4, 2e-10).status == ZMG_OK);
}

static void refinement(void)
{
    for (size_t n = 9; n <= 65; n = 2*n-1) {
        double h = 1.0/(n-1), pi = acos(-1.0);
        zmg_grid g = {n, 2, h, ZMG_DIRICHLET};
        for (size_t i = 0; i < n*n; ++i)
            b[i] = sin(pi*(i%n)*h)*sin(pi*(i/n)*h);
        zmg_result r = zmg_solve(g, work, rhs, 12, 1e-10);
        assert(r.status == ZMG_OK && r.cycles <= 12);
    }
}

static void guards(void)
{
    zmg_grid g = {5, 2, 1, ZMG_NEUMANN};
    assert(!zmg_workspace((zmg_grid){6, 2, 1, ZMG_NEUMANN}));
    assert(!zmg_workspace((zmg_grid){1, 2, 1, ZMG_NEUMANN}));
    zmg_grid solid = {2, 2, 1, ZMG_NEUMANN};
    assert(zmg_project(solid, work, vel, 3, 0).status == ZMG_INVALID);
    assert(!zmg_workspace((zmg_grid){5, 2, 0, ZMG_NEUMANN}));
    assert(!zmg_workspace((zmg_grid){5, 4, 1, ZMG_NEUMANN}));
    assert(!zmg_workspace((zmg_grid){SIZE_MAX/2+2, 3, 1, ZMG_NEUMANN}));
    assert(!zmg_workspace((zmg_grid){5, 2, NAN, ZMG_NEUMANN}));
    zmg_buffer small = {w,124}, empty = {NULL,C}, overlap = {w+1,C};
    assert(zmg_solve(g, small, rhs, 1, 0).status == ZMG_INVALID);
    assert(zmg_solve(g, work, empty, 1, 0).status == ZMG_INVALID);
    assert(zmg_solve(g, work, overlap, 1, 0).status == ZMG_INVALID);
    assert(zmg_project(g, work, overlap, 1, 0).status == ZMG_INVALID);
    assert(zmg_divergence(g, vel, vel) == ZMG_INVALID);
    assert(zmg_divergence(g, empty, rhs) == ZMG_INVALID);
    b[0] = NAN;
    assert(zmg_solve(g, work, rhs, 1, 0).status == ZMG_INVALID);
    u[0] = INFINITY;
    assert(zmg_project(g, work, vel, 1, 0).status == ZMG_INVALID);
    memset(b, 0, sizeof b);
    assert(zmg_solve(g, work, rhs, 1, 0).status == ZMG_OK);
    b[0] = DBL_MAX;
    b[1] = -DBL_MAX;
    assert(zmg_solve(g, work, rhs, 1, 0).status == ZMG_RANGE);
}

int main(void)
{
    uint64_t hash = manufactured();
    refinement();
    neumann();
    projection((zmg_grid){33, 2, 1.0/32, ZMG_NEUMANN});
    projection((zmg_grid){17, 3, 0.125, ZMG_NEUMANN});
    projection((zmg_grid){17, 3, 0.125, ZMG_DIRICHLET});
    guards();
    printf("%016" PRIx64 "\n", hash);
    return 0;
}
