/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zhydro/zhydro.h"
#undef NDEBUG
#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

enum { capacity = 2048 };
static zhydro_cell cells[capacity], work[2*capacity];
static uint64_t digest = UINT64_C(14695981039346656037);

static zhydro_grid basin(size_t nx, size_t ny)
{
    memset(cells, 0, sizeof cells);
    return (zhydro_grid){nx,ny,0.25,0.2,9.81,0,cells,work,capacity,2*capacity};
}

static void record(double x)
{
    uint64_t word = (uint64_t)llround(1e7*x);
    for (int i = 0; i < 8; ++i) {
        digest = (digest ^ (word & 255))*UINT64_C(1099511628211);
        word >>= 8;
    }
}

static void island(void)
{
    zhydro_grid g = basin(43,37);
    double initial[capacity], vmax = 0, error = 0;
    size_t wet = 0;
    for (size_t i = 0; i < g.nx*g.ny; ++i) {
        double x = (double)(i%g.nx)-21, y = (double)(i/g.nx)-18;
        cells[i].bed = 2*exp(-0.012*(x*x+y*y)) + 0.35*sin(x)*cos(y);
        cells[i].h = fmax(0, 1.13-cells[i].bed);
        initial[i] = cells[i].h + cells[i].bed;
        wet += cells[i].h > 0;
    }
    assert(wet > 0 && wet < g.nx*g.ny);
    for (int k = 0; k < 100; ++k) {
        assert(zhydro_step(&g, 1) > 0);
        for (size_t i = 0; i < g.nx*g.ny; ++i) {
            zhydro_cell a = cells[i];
            assert(a.h >= 0);
            if (a.h > 0) vmax = fmax(vmax, fmax(fabs(a.hu),fabs(a.hv))/a.h);
            else assert(a.hu == 0 && a.hv == 0);
            error = fmax(error, fabs((a.h+a.bed)-initial[i]));
        }
    }
    assert(vmax < 1e-12 && error < 1e-12);
    record(vmax);
    record(error);
}

static double volume(zhydro_grid g)
{
    double sum = 0;
    for (size_t i = 0; i < g.nx*g.ny; ++i) {
        assert(cells[i].h >= 0);
        sum += cells[i].h;
    }
    return sum*g.dx*g.dy;
}

static void breach(void)
{
    zhydro_grid g = basin(80,16);
    for (size_t i = 0; i < g.nx*g.ny; ++i) {
        double x = (double)(i%g.nx);
        cells[i].h = x < 22 ? 1 : 0;
        cells[i].bed = fmax(0, x-36)*(0.02+0.001*(i/g.nx));
    }
    double start = volume(g);
    for (int k = 0; k < 180; ++k) {
        double dt = zhydro_step(&g, 1);
        assert(dt > 0 && dt < 0.1);
        assert(fabs(volume(g)-start) < 1e-11);
    }
    assert(cells[42].h > 0.01 && fabs(cells[42].hv) > 1e-8);
    for (size_t i = 0; i < g.nx*g.ny; ++i) {
        record(cells[i].h);
        record(cells[i].hu);
        record(cells[i].hv);
    }
}

static double centroid(zhydro_grid g)
{
    double mass = 0, moment = 0;
    for (size_t i = 0; i < g.nx; ++i) {
        mass += cells[i].h-2;
        moment += i*g.dx*(cells[i].h-2);
    }
    return moment/mass;
}

static void pulse(void)
{
    zhydro_grid g = basin(480,1);
    double c = sqrt(g.gravity*2);
    for (size_t i = 0; i < g.nx; ++i) {
        double x = ((double)i-120)/16;
        double dh = 1e-5*exp(-x*x);
        cells[i].h = 2+dh;
        cells[i].hu = c*dh;
    }
    double start = centroid(g), t = 0;
    for (int k = 0; k < 240; ++k) {
        double dt = zhydro_step(&g, 1);
        assert(dt > 0);
        t += dt;
    }
    double speed = (centroid(g)-start)/t;
    assert(fabs(speed/c-1) < 0.03);
    record(speed);
}

static void guards(void)
{
    zhydro_grid g = basin(3,2);
    cells[0].h = 1;
    assert(!zhydro_step(NULL,1) && !zhydro_wake(NULL,0,1,1,0,0));
    assert(!zhydro_step(&g,NAN) && !zhydro_step(&g,0));
    g.capacity = 5;
    assert(!zhydro_step(&g,1));
    g.capacity = 6;
    g.work_capacity = 11;
    assert(!zhydro_step(&g,1));
    g.work_capacity = 12;
    g.work = cells+1;
    assert(!zhydro_step(&g,1));
    g.work = NULL;
    assert(!zhydro_step(&g,1));
    g.work = work;
    g.nx = SIZE_MAX;
    assert(!zhydro_step(&g,1));
    g.nx = 3;
    cells[5].bed = NAN;
    assert(!zhydro_step(&g,1));
    cells[5].bed = 0;
    cells[0].hu = DBL_MAX;
    assert(!zhydro_step(&g,1));
    cells[0].hu = 0;
    assert(!zhydro_wake(&g,0,1,0.1,NAN,0));
    assert(!zhydro_wake(&g,0,1,2,0,0));
    assert(!zhydro_wake(&g,0,4,1,0,0));
    assert(!zhydro_wake(&g,0,6,1,0,0));
    assert(cells[0].h == 1 && cells[1].h == 0);
}

static void wake(void)
{
    zhydro_grid g = basin(3,3);
    cells[4].h = 1;
    assert(zhydro_wake(&g,4,7,0.25,2,-1));
    assert(cells[4].h == 0.75 && cells[7].h == 0.25);
    assert(cells[7].hu == 0.5 && cells[7].hv == -0.25);
    zhydro_cell before[9];
    memcpy(before, cells, sizeof before);
    double dt = zhydro_step(&g,0.01);
    assert(dt > 0);
    zhydro_cell a = cells[7];
    memcpy(cells, before, sizeof before);
    g.manning = 0.2;
    assert(zhydro_step(&g,0.01) == dt);
    assert(cells[7].h == a.h);
    assert(fabs(cells[7].hu) < fabs(a.hu));
    assert(fabs(cells[7].hv) < fabs(a.hv));
    record(cells[7].hu);
}

int main(void)
{
    guards();
    island();
    breach();
    pulse();
    wake();
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
