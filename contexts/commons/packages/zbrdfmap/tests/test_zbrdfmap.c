/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zbrdfmap/zbrdfmap.h"
#undef NDEBUG
#include <assert.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

static void sequence(void)
{
    const double v[] = {0, .5, .25, .75, .125, .625, .375, .875};
    for (unsigned i = 0; i < 8; ++i) {
        zbrdfmap_point p = zbrdfmap_hammersley(i,8);
        assert(p.u == i/8.0 && p.v == v[i]);
    }
    assert(zbrdfmap_hammersley(1u<<31,UINT32_MAX).v == 0x1p-32);
    assert(isnan(zbrdfmap_hammersley(0,0).v));
    assert(zbrdfmap_sobol(2).u == .75 && zbrdfmap_sobol(2).v == .25);
    assert(zbrdfmap_sobol(3).u == .25 && zbrdfmap_sobol(3).v == .75);
}

static void furnace(void)
{
    const double roughness[] = {0, .05, .25, .5, .75, 1};
    zbrdfmap_dfg d;
    for (unsigned i = 0; i < 6; ++i) {
        for (unsigned j = 0; j <= 100; ++j) {
            assert(zbrdfmap_integrate(j/100.0,roughness[i],4096,&d));
            double e = d.a+d.b;
            assert(d.a >= 0 && d.b >= 0 && e > 0 && e <= 1);
            assert(zbrdfmap_compensation(d) == 1/e);
            assert(zbrdfmap_ibl(d,1,1) == 1);
        }
    }
    /* At normal incidence and alpha=1 the integral is int_0^1 x/(1+x) dx. */
    assert(fabs(d.a+d.b-(1-log(2))) < .0002);
    assert(zbrdfmap_integrate(.5,0,1,&d));
    assert(d.b == 1.0/32 && d.a == 31.0/32);
    assert(zbrdfmap_ibl(d,.5,2) == 1.03125);
    assert(zbrdfmap_integrate(0,0,1,&d) && d.b == 1 && d.a == 0);
}

static void uniform(void)
{
    double data[6*64], chain[6*(64+16+4+1)];
    zbrdfmap_cube c = {data,384,8};
    for (size_t i = 0; i < 384; ++i) data[i] = 2.5;
    assert(!zbrdfmap_mips(c,chain,509));
    assert(zbrdfmap_mips(c,chain,510));
    for (size_t i = 0; i < 510; ++i) assert(fabs(chain[i]-2.5) < 1e-6);
}

static void edge(zbrdfmap_cube c, unsigned axis, int s, int t)
{
    for (int j = -10; j <= 10; ++j) {
        double d[3] = {0};
        d[axis] = j*.1;
        d[(axis+1)%3] = s*(1+1e-10);
        d[(axis+2)%3] = t;
        zbrdfmap_vec a = {d[0],d[1],d[2]};
        d[(axis+1)%3] = s;
        d[(axis+2)%3] = t*(1+1e-10);
        zbrdfmap_vec b = {d[0],d[1],d[2]};
        assert(fabs(zbrdfmap_sample(c,a)-zbrdfmap_sample(c,b)) < 1e-6);
    }
}

static void seams(void)
{
    double data[96];
    zbrdfmap_cube c = {data,96,4};
    for (unsigned i = 0; i < 96; ++i) data[i] = i;
    for (unsigned f = 0; f < 6; ++f) {
        zbrdfmap_vec d = zbrdfmap_direction(f,.25,-.25);
        assert(fabs(zbrdfmap_sample(c,d)-(16*f+6)) < 1e-12);
    }
    for (unsigned axis = 0; axis < 3; ++axis)
        for (int s = -1; s <= 1; s += 2)
            for (int t = -1; t <= 1; t += 2) edge(c,axis,s,t);
}

static void sun(void)
{
    enum { side = 13, face = side*side, count = 6*face, peak = face/2 };
    double data[count] = {0}, filtered[count];
    zbrdfmap_cube c = {data,count,side};
    data[peak] = 100;
    assert(zbrdfmap_filter(c,0,side,filtered,count));
    for (size_t i = 0; i < count; ++i) assert(filtered[i] == data[i]);
    assert(zbrdfmap_filter(c,.8,side,filtered,count));
    assert(filtered[peak] < 5 && filtered[peak] > filtered[peak+1]);
    for (unsigned k = 1; k <= side/2; ++k)
        assert(filtered[peak+k] > 0 && filtered[peak+k] < filtered[peak+k-1]);
    double before = 0, after = 0, area = 0;
    for (size_t i = 0; i < count; ++i) {
        size_t x = i%side, y = i/side%side;
        double w = zbrdfmap_area(side,x,y);
        area += w;
        if (zbrdfmap_direction(i/face,(2*x+1.0)/side-1,(2*y+1.0)/side-1).x > 0) {
            before += w*data[i];
            after += w*filtered[i];
        } else assert(filtered[i] == 0);
    }
    assert(fabs(area-4*acos(-1)) < 1e-11);
    assert(fabs(after/before-1) < .005);
}

static void guards(void)
{
    zbrdfmap_dfg d[4];
    assert(!zbrdfmap_integrate(1,0,0,d));
    assert(!zbrdfmap_integrate(1,0,1,NULL));
    assert(!zbrdfmap_integrate(NAN,.2,4,d));
    assert(!zbrdfmap_integrate(.5,INFINITY,4,d));
    assert(!zbrdfmap_lut(2,2,4,d,3));
    assert(!zbrdfmap_lut(SIZE_MAX,2,1,d,SIZE_MAX));
    assert(!zbrdfmap_lut(2,2,1,NULL,4));
    assert(!zbrdfmap_digest(NULL,3));
    assert(isnan(zbrdfmap_ibl((zbrdfmap_dfg){0},1,1)));
    assert(isnan(zbrdfmap_direction(6,0,0).x));
    assert(isnan(zbrdfmap_direction(0,NAN,0).y));
    double data[12] = {0};
    zbrdfmap_cube c = {data,6,1};
    assert(!zbrdfmap_filter(c,0,1,NULL,6));
    assert(!zbrdfmap_filter(c,NAN,1,data+6,6));
    assert(!zbrdfmap_filter(c,.5,1,data+1,6));
    assert(!zbrdfmap_filter(c,.5,SIZE_MAX,data+6,SIZE_MAX));
    assert(!zbrdfmap_mips(c,data,6));
    assert(isnan(zbrdfmap_sample(c,(zbrdfmap_vec){0})));
    data[5] = NAN;
    assert(!zbrdfmap_mips(c,data+6,6));
    c.side = SIZE_MAX;
    assert(!zbrdfmap_mips(c,data+6,6));
}

int main(void)
{
    sequence();
    furnace();
    uniform();
    seams();
    sun();
    guards();
    zbrdfmap_dfg lut[81];
    assert(zbrdfmap_lut(9,9,2048,lut,81));
    uint64_t h = zbrdfmap_digest(lut,81);
    assert(h == UINT64_C(0xe79653006622374c));
    printf("%016" PRIx64 "\n",h);
    return 0;
}
