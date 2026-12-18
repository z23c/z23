/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zflip/zflip.h"
#include <inttypes.h>
#include <stdio.h>
#include <math.h>
#undef NDEBUG
#include <assert.h>

enum { capacity = 13*17*13*7 };
static double arena[capacity];
static uint64_t digest = UINT64_C(14695981039346656037);

static void record(double x)
{
    assert(fabs(x) < 1e8);
    uint64_t bits = (uint64_t)(int64_t)(x*100000);
    for (int i=0; i<8; ++i) {
        digest = (digest ^ (uint8_t)bits)*UINT64_C(1099511628211);
        bits >>= 8;
    }
}

static zflip_config config(void)
{
    return (zflip_config){.nx=10,.ny=10,.nz=1,.iterations=2000,.kernel=ZFLIP_QUADRATIC};
}

static zflip_result run(zflip_config c, zflip_particle *p, size_t n, double dt)
{
    assert(zflip_size(c) <= capacity);
    zflip_result r = zflip_step(c,p,n,dt,arena,zflip_size(c));
    assert(r.ok);
    return r;
}

static double angular(const zflip_particle *p)
{
    double sum = 0;
    for (int i=0; i<16; ++i)
        sum += p[i].mass*((p[i].x[0]-5)*p[i].v[1]-(p[i].x[1]-5)*p[i].v[0]
                         +.25*(p[i].C[1][0]-p[i].C[0][1]));
    return sum;
}

static double rotation(zflip_mode mode)
{
    zflip_config c = config();
    c.mode = mode;
    zflip_particle p[16];
    for (int i=0; i<16; ++i) {
        double x = (i%4-1.5)*.5, y = (i/4-1.5)*.5;
        p[i] = (zflip_particle){.x={5+x,5+y},.v={-y,x},.mass=1};
        if (mode == ZFLIP_APIC) {
            p[i].C[0][1] = -1;
            p[i].C[1][0] = 1;
        }
    }
    double initial = angular(p);
    for (int j=0; j<8; ++j) run(c,p,16,0);
    if (mode == ZFLIP_APIC)
        for (int i=0; i<16; ++i) {
            assert(fabs(p[i].v[0]+p[i].x[1]-5) < 1e-12);
            assert(fabs(p[i].v[1]-p[i].x[0]+5) < 1e-12);
            assert(fabs(p[i].C[1][0]-1) < 1e-12);
            assert(fabs(p[i].C[0][1]+1) < 1e-12);
        }
    record(angular(p));
    return fabs(angular(p)/initial-1);
}

static void blend(void)
{
    zflip_config c = config();
    for (int j=0; j<=4; ++j) {
        c.alpha = j*.25;
        zflip_particle p[] = {{{4,4},{2},{{0}},1},{{4,4},{-1},{{0}},2}};
        run(c,p,2,0);
        assert(fabs(p[0].v[0]-2*c.alpha) < 1e-12);
        assert(fabs(p[1].v[0]+c.alpha) < 1e-12);
    }
}

static void verify(zflip_result r, int dim)
{
    assert(r.max_div < 1e-5);
    size_t cells = 0;
    for (size_t i=0; i<r.count; ++i) {
        if (!r.fluid[i]) continue;
        ++cells;
        double d = 0;
        for (int a=0; a<dim; ++a)
            d += r.velocity[a][i+r.stride[a]]-r.velocity[a][i];
        assert(fabs(d) < 1e-5);
    }
    assert(cells);
}

static void hydrostatic(zflip_solver solver)
{
    zflip_config c = config();
    c.solver = solver;
    c.gravity[1] = -9.81;
    zflip_particle p[100];
    for (int i=0; i<100; ++i)
        p[i] = (zflip_particle){.x={i%10+.5,i/10+.5},.mass=1};
    zflip_result r = run(c,p,100,.1);
    verify(r,2);
    for (int i=0; i<100; ++i) {
        size_t j = i%10+i/10*r.stride[1];
        assert(r.fluid[j] && fabs(p[i].v[1]) < 1e-6);
        if (i>=10) assert(fabs(r.pressure[j]-r.pressure[j-r.stride[1]]+9.81) < 1e-5);
        if (i<10) assert(r.velocity[1][j] == 0 && r.velocity[1][j+110] == 0);
    }
}

static double volume(zflip_kernel kernel, double strength)
{
    zflip_config c = config();
    c.nz = 6;
    c.kernel = kernel;
    c.confinement = strength;
    zflip_particle p[96];
    for (int i=0; i<96; ++i)
        p[i] = (zflip_particle){.x={2.25+i%6,2.25+i/6%4,1.25+i/24},
                                .v={i%5-2,i%7-3,i%3-1},.mass=1};
    zflip_result r = run(c,p,96,.1);
    verify(r,3);
    double sum = 0;
    for (int i=0; i<96; ++i) sum += p[i].v[2]*p[i].v[2];
    record(sum);
    return sum;
}

static void collapse(void)
{
    zflip_config c = config();
    c.nx = 16;
    c.gravity[1] = -9.81;
    c.alpha = .95;
    zflip_particle p[128];
    for (int i=0; i<128; ++i)
        p[i] = (zflip_particle){.x={.25+.5*(i%8),.25+.5*(i/8)},.mass=.25};
    double height = 0, reach = 0;
    for (int k=0; k<70; ++k) {
        verify(run(c,p,128,.025),2);
        double energy = 0, mass = 0;
        height = reach = 0;
        for (int i=0; i<128; ++i) {
            assert(p[i].mass == .25);
            mass += p[i].mass;
            height += p[i].x[1]/128;
            if (p[i].x[0] > reach) reach = p[i].x[0];
            for (int a=0; a<2; ++a) {
                assert(p[i].x[a] >= 0 && p[i].x[a] < (a ? 10 : 16));
                energy += .5*p[i].mass*p[i].v[a]*p[i].v[a];
            }
        }
        assert(mass == 32 && energy <= 32*9.81*4);
        record(energy);
    }
    assert(height < 3 && reach > 6);
    record(height);
    record(reach);
}

static void slip(void)
{
    zflip_config c = config();
    c.mode = ZFLIP_APIC;
    c.kernel = ZFLIP_LINEAR;
    zflip_particle p = {.x={4.25,0},.v={2,-3},.mass=1};
    zflip_result r = run(c,&p,1,0);
    assert(r.velocity[1][4] == 0 && p.v[1] == 0 && p.v[0] == 2);
    p = (zflip_particle){.x={4.25,4.25},.v={1,2},.C={{2,-3},{4,1}},.mass=1};
    run(c,&p,1,0);
    assert(p.v[0] == 1 && p.v[1] == 2);
    assert(p.C[0][0] == 2 && p.C[0][1] == -3);
    assert(p.C[1][0] == 4 && p.C[1][1] == 1);
}

static void trajectory(void)
{
    zflip_config c = config();
    c.mode = ZFLIP_APIC;
    zflip_particle p = {.x={4.25,4.25},.v={1,0},.C={{0,-1},{1,0}},.mass=1};
    run(c,&p,1,.1);
    assert(fabs(p.x[0]-4.35) < 1e-12);
    assert(fabs(p.x[1]-4.255) < 1e-12);
    p = (zflip_particle){.x={4.5,4.5},.v={2,0},.mass=1};
    run(c,&p,1,1);
    assert(p.x[0] > 5.5 && p.x[0] < 6.5);
}

static void exhausted(void)
{
    zflip_config c = config();
    c.iterations = 1;
    c.gravity[1] = -1;
    zflip_particle p[3];
    for (int i=0; i<3; ++i) p[i] = (zflip_particle){.x={4.5,i+.5},.mass=1};
    assert(!zflip_step(c,p,3,.1,arena,capacity).ok);
    for (int i=0; i<3; ++i) assert(p[i].v[1] == 0 && p[i].x[1] == i+.5);
}

static void reject(void)
{
    zflip_config c = config();
    zflip_particle p = {.x={3,3},.mass=1};
    assert(!zflip_step(c,&p,1,.1,arena,zflip_size(c)-1).ok);
    assert(!zflip_step(c,(zflip_particle *)(arena+1),1,.1,arena,capacity).ok);
    assert(!zflip_step(c,&p,SIZE_MAX,.1,arena,capacity).ok);
    assert(!zflip_step(c,&p,1,NAN,arena,capacity).ok);
    assert(!zflip_step(c,&p,1,.1,arena,SIZE_MAX).ok);
    p.x[0] = NAN;
    assert(!zflip_step(c,&p,1,.1,arena,capacity).ok);
    c.alpha = 1.01;
    assert(!zflip_size(c));
    c.alpha = 0;
    c.nx = c.ny = c.nz = INT32_MAX;
    assert(!zflip_size(c));
}

int main(void)
{
    assert(rotation(ZFLIP_APIC) < 1e-12);
    assert(rotation(ZFLIP_BLEND) > .9);
    blend();
    hydrostatic(ZFLIP_PCG);
    hydrostatic(ZFLIP_RBGS);
    assert(volume(ZFLIP_LINEAR,0) > 0);
    double base = volume(ZFLIP_QUADRATIC,0);
    assert(fabs(volume(ZFLIP_QUADRATIC,1)-base) > 1e-4);
    collapse();
    slip();
    trajectory();
    exhausted();
    reject();
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
