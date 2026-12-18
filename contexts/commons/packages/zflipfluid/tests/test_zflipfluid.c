/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zflipfluid/zflipfluid.h"
#undef NDEBUG
#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

static void kernels(zff_grid g)
{
    double x[] = {1.125, 1.8125, 2.25};
    size_t needed[] = {0,3,9,27};
    for (g.dim = 1; g.dim <= 3; ++g.dim) {
        zff_sample s[27];
        size_t n = zff_kernel(g,x,s,27);
        assert(n == needed[g.dim]);
        double sum = 0;
        for (size_t k = 0; k < n; ++k) sum += s[k].weight;
        assert(sum == 1);
        for (unsigned i = 0; i < g.dim; ++i) {
            double first = 0, grad = 0;
            for (size_t k = 0; k < n; ++k) {
                first += s[k].weight * s[k].offset[i];
                grad += s[k].gradient[i];
            }
            assert(fabs(first) < 1e-12);
            assert(fabs(grad) < 1e-12);
            for (unsigned j = 0; j < g.dim; ++j) {
                double d = 0, deriv = 0;
                for (size_t k = 0; k < n; ++k) {
                    d += s[k].weight * s[k].offset[i] * s[k].offset[j];
                    deriv += s[k].gradient[i] * s[k].offset[j];
                }
                assert(fabs(d - (i == j ? g.dx*g.dx/4 : 0)) < 1e-12);
                assert(fabs(deriv - (i == j)) < 1e-12);
            }
        }
    }
}

static void compare(zff_stats a, zff_stats b)
{
    for (unsigned i = 0; i < 3; ++i) {
        assert(fabs(a.linear[i]-b.linear[i]) < 1e-11);
        assert(fabs(a.angular[i]-b.angular[i]) < 1e-11);
    }
    assert(fabs(a.energy-b.energy) < 1e-11);
}

static uint64_t vortex(zff_grid g)
{
    zff_particle p[8], pic[8];
    for (unsigned k = 0; k < 8; ++k) {
        double x = (k&1) ? 0.31 : -0.31;
        double y = (k&2) ? 0.42 : -0.42;
        double z = (k&4) ? 0.27 : -0.27;
        p[k] = (zff_particle){.mass=1, .x={2+x,2+y,2+z},
            .v={0.2-y,0.1+x,-0.15}, .c={{0,-1},{1,0}}};
        pic[k] = p[k];
        memset(pic[k].c, 0, sizeof(pic[k].c));
    }
    zff_stats start, end, plain, damped;
    assert(zff_measure(g,p,8,&start));
    assert(fabs(start.angular[2] - 8*(0.31*0.31+0.42*0.42-0.2+0.125)) < 1e-12);
    for (unsigned step = 0; step < 20; ++step) {
        assert(zff_p2g(g,p,8));
        assert(zff_g2p(g,p,8,0,1));
        assert(zff_measure(g,p,8,&end));
        compare(start,end);
    }
    assert(zff_measure(g,pic,8,&plain));
    assert(zff_p2g(g,pic,8));
    assert(zff_g2p(g,pic,8,0,0));
    assert(zff_measure(g,pic,8,&damped));
    assert(damped.angular[2] < plain.angular[2] - 0.01);
    assert(damped.energy < plain.energy);
    return end.digest;
}

static void translation(zff_grid g)
{
    zff_particle p[] = {
        {.mass=2, .x={1.13,1.41,2.1}, .v={1.1,-2,3}},
        {.mass=3, .x={1.25,1.5,2.3}, .v={1.1,-2,3}}
    };
    assert(zff_p2g(g,p,2));
    assert(zff_g2p(g,p,2,0,1));
    for (unsigned i = 0; i < 2; ++i) {
        assert(fabs(p[i].v[0]-1.1) < 1e-12);
        assert(fabs(p[i].v[1]+2) < 1e-12);
        assert(fabs(p[i].v[2]-3) < 1e-12);
    }
    for (size_t k = 0; k < g.capacity; ++k) g.nodes[k].v[0] += 2;
    p[0].v[0] += 1;
    assert(zff_g2p(g,p,2,0.25,0.5));
    assert(fabs(p[0].v[0]-3.35) < 1e-12);

    zff_particle a = {.mass=1, .x={1,1,1}, .c={{0,4}}};
    assert(zff_p2g(g,&a,1));
    a.v[0] = 4;
    assert(zff_g2p(g,&a,1,0.75,0.5));
    assert(a.v[0] == 3 && a.c[0][1] == 2);
}

static void walls(zff_grid g)
{
    const zff_particle orig = {.mass=1, .x={1,0,1}, .v={1,-2,3},
        .c={{1,2,3},{4,5,6},{7,8,9}}};
    const double r[] = {1,-1,1};
    zff_particle reflected = orig;
    assert(zff_p2g(g,&reflected,1));
    for (unsigned i = 0; i < g.dim; ++i) {
        assert(reflected.v[i] == r[i]*orig.v[i]);
        for (unsigned j = 0; j < g.dim; ++j)
            assert(reflected.c[i][j] == r[i]*orig.c[i][j]*r[j]);
    }

    g.dim = 1;
    zff_particle p[2] = {{.mass=1, .x={-100}, .v={-2}}, {.v={7}}};
    assert(zff_p2g(g,p,2));
    assert(p[0].x[0] == g.dx && p[0].v[0] == 2);
    for (size_t k = 0; k < g.extent[0]; ++k) g.nodes[k].v[0] = k*g.dx;
    p[0].x[0] = 1;
    assert(zff_advect(g,p,2,0.5));
    assert(p[0].x[0] == 1.625);
    assert(zff_advect(g,p,2,2));
    assert(p[0].x[0] == 3 && p[0].v[0] == -2);
    assert(zff_g2p(g,p,2,1,0));
    assert(p[1].x[0] == 0 && p[1].v[0] == 7);
}

static void guards(zff_grid g)
{
    zff_particle p = {.mass=1};
    zff_sample s[27];
    assert(!zff_kernel(g,p.x,s,26));
    assert(!zff_kernel(g,NULL,s,27));
    assert(!zff_kernel(g,s[0].offset,s,27));
    assert(!zff_p2g(g,NULL,1));
    assert(!zff_p2g(g,&p,SIZE_MAX));
    assert(!zff_p2g(g,(void *)g.nodes,1));
    assert(!zff_measure(g,&p,1,(void *)&p));
    assert(!zff_g2p(g,&p,1,1.1,0));
    assert(!zff_g2p(g,&p,1,0,1.1));
    assert(!zff_g2p(g,&p,1,-0.1,0));
    assert(!zff_g2p(g,&p,1,0,-0.1));
    assert(!zff_advect(g,&p,1,NAN));
    p.c[0][1] = NAN;
    assert(!zff_p2g(g,&p,1));
    p.c[0][1] = DBL_MAX;
    assert(!zff_p2g(g,&p,1));
    p.c[0][1] = 0;
    g.capacity--;
    assert(!zff_p2g(g,&p,1));
    g.capacity++;
    g.extent[0] = SIZE_MAX;
    assert(!zff_p2g(g,&p,1));
}

int main(void)
{
    zff_node nodes[512];
    zff_grid g = {3, {8,8,8}, 0.5, nodes, 512};
    kernels(g);
    translation(g);
    walls(g);
    guards(g);
    uint64_t digest = vortex(g);
    assert(digest == vortex(g));
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
