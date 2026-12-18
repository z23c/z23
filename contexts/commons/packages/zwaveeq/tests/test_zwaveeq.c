/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zwaveeq/zwaveeq.h"
#undef NDEBUG
#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

static uint64_t digest = UINT64_C(14695981039346656037);

static void record(double v)
{
    uint64_t bits = (uint64_t)llround(v*1e9);
    for (int i = 0; i < 8; ++i) {
        digest = (digest ^ (uint8_t)bits)*UINT64_C(1099511628211);
        bits >>= 8;
    }
}

static void standing(void)
{
    enum { N = 24, M = N*5*7 };
    double data[3*M];
    zwaveeq s;
    zwaveeq_config g = {.nx=N,.ny=5,.nz=7,.c=2,.dt=0.125,.h=0.5};
    assert(zwaveeq_init(&s,g,data,3*M));
    double k = acos(-1.0)/N;
    double phase = 2*asin(0.5*sin(k/2));
    for (size_t i = 0; i < M; ++i) {
        s.pressure[i] = cos(k*(i%N+0.5));
        s.previous[i] = s.pressure[i]*cos(phase);
    }
    double e = zwaveeq_energy(&s);
    assert(e > 0);
    for (int t = 1; t <= 200; ++t) {
        assert(zwaveeq_step(&s,NULL));
        for (size_t i = 0; i < M; ++i)
            assert(fabs(s.pressure[i]-cos(k*(i%N+0.5))*cos(t*phase)) < 1e-10);
        assert(fabs(zwaveeq_energy(&s)/e-1) < 1e-10);
        record(s.pressure[0]);
    }
}

static double pulse(bool open, size_t sponge)
{
    enum { N = 41, M = N*N*N, C = N/2, D = 7, T = 18 };
    static double data[3*M];
    zwaveeq s;
    zwaveeq_config g = {.nx=N,.ny=N,.nz=N,.c=1,.dt=0.55,.h=1,
                         .mur=open,.sponge=sponge};
    assert(zwaveeq_init(&s,g,data,3*M));
    double rir[151] = {0}, reflected = 0;
    int peak = 0;
    for (int t = 1; t <= 150; ++t) {
        zwaveeq_source a = {C,C,C,zwaveeq_gaussian(t,T,4)};
        assert(zwaveeq_step(&s,&a));
        rir[t] = zwaveeq_probe(&s,C+D,C,C);
        if (t < 50 && rir[t] > rir[peak]) peak = t;
        if (t >= 60) reflected += rir[t]*rir[t];
        record(rir[t]);
    }
    assert(rir[peak] > 0.01);
    assert(fabs(peak-T-D*g.h/(g.c*g.dt)) <= 1);
    return reflected;
}

static void guards(void)
{
    double data[81], before[81];
    zwaveeq_config g = {.nx=3,.ny=3,.nz=3,.c=1,.dt=0.5,.h=1};
    zwaveeq s;
    assert(zwaveeq_init(&s,g,data,81));
    for (int i = 0; i < 50; ++i) assert(zwaveeq_step(&s,NULL));
    for (int i = 0; i < 81; ++i) assert(data[i] == 0);
    assert(zwaveeq_energy(&s) == 0);
    assert(!zwaveeq_init(NULL,g,data,81));
    assert(!zwaveeq_init(&s,g,NULL,81));
    assert(!zwaveeq_init(&s,g,data,80));
    union { zwaveeq state; double values[81]; } alias;
    assert(!zwaveeq_init(&alias.state,g,alias.values,81));
    g.solid = (unsigned char *)(data+5);
    g.solid_count = 27;
    assert(!zwaveeq_init(&s,g,data,81));
    g.solid = NULL;
    s.pressure[13] = 7;
    assert(zwaveeq_probe(&s,0.5,0.5,0.5) == 0.875);
    assert(zwaveeq_probe(&s,2,2,2) == 0);
    assert(isnan(zwaveeq_probe(&s,NAN,1,1)));
    assert(isnan(zwaveeq_probe(&s,3,1,1)));
    assert(isnan(zwaveeq_probe(NULL,0,0,0)));
    assert(!zwaveeq_step(NULL,NULL));
    assert(!zwaveeq_step(&s,&(zwaveeq_source){1,1,1,NAN}));
    assert(!zwaveeq_step(&s,&(zwaveeq_source){3,1,1,1}));
    memcpy(before,data,sizeof data);
    unsigned char state[sizeof s];
    memcpy(state,&s,sizeof s);
    g.dt = nextafter(sqrt(1.0/3),1);
    assert(!zwaveeq_init(&s,g,data,81));
    g.dt = NAN;
    assert(!zwaveeq_init(&s,g,data,81));
    g.dt = DBL_MAX;
    g.c = DBL_MAX;
    assert(!zwaveeq_init(&s,g,data,81));
    g = s.grid;
    g.nx = SIZE_MAX;
    assert(!zwaveeq_init(&s,g,data,SIZE_MAX));
    assert(!memcmp(state,&s,sizeof s) && !memcmp(before,data,sizeof data));
    s.previous[0] = NAN;
    assert(!zwaveeq_step(&s,NULL));
    g = s.grid;
    g.c = g.h = DBL_TRUE_MIN;
    g.dt = 0.25;
    assert(zwaveeq_init(&s,g,data,81) && s.lambda == 0.25);
}

static void barrier(void)
{
    unsigned char mask[45] = {0};
    for (int i = 2; i < 45; i += 5) mask[i] = 1;
    zwaveeq_config g = {5,3,3,1,sqrt(1.0/3),1,false,0,mask,45};
    zwaveeq s;
    double data[135];
    assert(zwaveeq_init(&s,g,data,135));
    assert(!zwaveeq_step(&s,&(zwaveeq_source){2,1,1,1}));
    assert(zwaveeq_ricker(0,0,1) == 1);
    assert(zwaveeq_ricker(0.5,0,1) < 0);
    assert(isnan(zwaveeq_ricker(0,0,-1)));
    assert(isnan(zwaveeq_gaussian(0,0,0)));
    assert(fabs(zwaveeq_gaussian(DBL_MAX,-DBL_MAX,DBL_MAX)-exp(-2)) < 1e-15);
    assert(zwaveeq_ricker(DBL_MAX,-DBL_MAX,1/DBL_MAX) < 0);
    assert(zwaveeq_step(&s,&(zwaveeq_source){1,1,1,1}));
    for (int i = 0; i < 50; ++i) {
        assert(zwaveeq_step(&s,NULL));
        assert(zwaveeq_probe(&s,3,1,1) == 0);
        assert(fabs(zwaveeq_energy(&s)-0.5) < 1e-10);
    }
}

int main(void)
{
    guards();
    standing();
    barrier();
    double rigid = pulse(false,0), mur = pulse(true,0), damped = pulse(true,6);
    assert(pulse(false,6) < rigid*0.5);
    assert(rigid > 0 && mur < rigid*0.1 && damped < rigid*0.1);
    printf("%016" PRIx64 "\n",digest);
    return 0;
}
