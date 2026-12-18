/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zsmoke/zsmoke.h"
#undef NDEBUG
#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

enum { X=17, Y=11, Z=9, S=X+1, R=S*(Y+1), N=R*(Z+1), CAP=13*N };
static double data[CAP];
static zsmoke g;
static uint64_t digest = UINT64_C(14695981039346656037);

#define CELLS for (int z=0; z<Z; ++z) for (int y=0; y<Y; ++y) for (int x=0; x<X; ++x)
#define I (x+S*y+R*z)

static void reset(void)
{
    assert(zsmoke_size(X,Y,Z) == CAP);
    assert(zsmoke_init(&g,X,Y,Z,data,CAP));
}

static void record(void)
{
    for (int i=0; i<6*N; ++i) {
        assert(isfinite(data[i]) && fabs(data[i]) < 1000);
        uint64_t v = (uint64_t)llround(data[i]*1e6);
        digest = (digest ^ v) * UINT64_C(1099511628211);
    }
}

static void check_divergence(void)
{
    double *u = zsmoke_field(&g,ZS_U);
    double *v = zsmoke_field(&g,ZS_V);
    double *w = zsmoke_field(&g,ZS_W);
    CELLS {
        int i = I;
        double div = u[i+1]-u[i]+v[i+S]-v[i]+w[i+R]-w[i];
        assert(fabs(div) < 1e-8);
        if (!x) assert(u[i] == 0 && u[i+X] == 0);
        if (!y) assert(v[i] == 0 && v[i+S*Y] == 0);
        if (!z) assert(w[i] == 0 && w[i+R*Z] == 0);
    }
}

static void projection(void)
{
    reset();
    uint32_t seed = 1;
    for (int i=0; i<3*N; ++i) {
        seed = seed*1664525u+1013904223u;
        data[i] = seed/2147483648.0-1;
    }
    assert(zsmoke_project(&g));
    check_divergence();
    record();
}

static double translate(bool corrected)
{
    reset();
    double *rho = zsmoke_field(&g,ZS_DENSITY);
    CELLS {
        int a=x-7, b=y-5, c=z-4;
        data[I] = 1;
        rho[I] = exp(-0.25*(a*a+b*b+c*c));
    }
    assert(zsmoke_advect(&g,0.375,corrected));
    double peak = 0, mass = 0, moment = 0;
    CELLS {
        double value = rho[I];
        assert(value >= 0 && value <= 1);
        peak = fmax(peak,value);
        mass += value;
        moment += value*x;
    }
    assert(fabs(moment/mass-7.375) < 0.04);
    record();
    return peak;
}

static void local_bounds(void)
{
    reset();
    double *rho = zsmoke_field(&g,ZS_DENSITY);
    CELLS {
        data[I] = 1;
        rho[I] = x < 4 ? 0 : x < 8 ? 2 : x < 12 ? 3 : 5;
    }
    assert(zsmoke_advect(&g,0.5,true));
    CELLS {
        if (x == 7) assert(rho[I] == 2);
        if (x == 8) assert(rho[I] >= 2 && rho[I] <= 3);
    }
}

static void plume(void)
{
    zsmoke_options o = {.dt=0.25, .alpha=1, .beta=1, .ambient=1,
                        .ignition=2, .burn_rate=1, .heat_yield=4, .smoke_yield=2};
    int i = 8+5*S+4*R;
    for (int hot=0; hot<=1; ++hot) {
        reset();
        double *t = zsmoke_field(&g,ZS_TEMPERATURE);
        double *rho = zsmoke_field(&g,ZS_DENSITY);
        double *fuel = zsmoke_field(&g,ZS_FUEL);
        CELLS t[I] = 1;
        t[i] = hot ? 3 : 0;
        rho[i] = hot ? 0 : 1;
        fuel[i] = 1;
        assert(zsmoke_step(&g,o));
        assert(fuel[i] == (hot ? 0.75 : 1));
        assert(t[i] == (hot ? 4 : 0));
        assert(rho[i] == (hot ? 0.5 : 1));
        double v = zsmoke_field(&g,ZS_V)[i+S];
        assert(hot ? v > 0 : v < 0);
        check_divergence();
        record();
    }
}

static double vortex(double strength)
{
    reset();
    int i = 8+5*S+4*R;
    data[i] = 1;
    data[i+S] = -1;
    data[N+i] = -1;
    data[N+i+1] = 1;
    assert(zsmoke_step(&g,(zsmoke_options){.dt=0.05,.confinement=strength}));
    check_divergence();
    record();
    return data[i]-data[i+S]-data[N+i]+data[N+i+1];
}

static void guards(void)
{
    assert(!zsmoke_size(1,Y,Z));
    assert(!zsmoke_size(SIZE_MAX,Y,Z));
    assert(!zsmoke_size(X,SIZE_MAX/2,Z));
    assert(!zsmoke_init(NULL,X,Y,Z,data,CAP));
    assert(!zsmoke_init(&g,X,Y,Z,NULL,CAP));
    assert(!zsmoke_init(&g,X,Y,Z,data,CAP-1));
    assert(!zsmoke_init(&g,X,Y,Z,data,SIZE_MAX));
    static union { zsmoke state; double buf[CAP]; } overlap;
    assert(!zsmoke_init(&overlap.state,X,Y,Z,overlap.buf,CAP));
    assert(!zsmoke_project(NULL));
    reset();
    assert(!zsmoke_field(&g,6));
    assert(!zsmoke_advect(&g,NAN,true));
    assert(!zsmoke_advect(&g,DBL_MAX,true));
    assert(!zsmoke_step(&g,(zsmoke_options){.dt=1,.beta=NAN}));
    data[N] = NAN;
    assert(!zsmoke_project(&g));
    data[N] = DBL_MAX;
    assert(!zsmoke_advect(&g,1,true));
    g.capacity--;
    assert(!zsmoke_field(&g,ZS_U));
}

int main(void)
{
    guards();
    reset();
    assert(zsmoke_step(&g,(zsmoke_options){.dt=1,.beta=1,.alpha=1,.confinement=1}));
    for (int i=0; i<6*N; ++i) assert(data[i] == 0);
    projection();
    double first = translate(false);
    double second = translate(true);
    assert(second > first);
    local_bounds();
    plume();
    double plain = vortex(0);
    assert(vortex(2) > plain);
    printf("%016" PRIx64 "\n",digest);
    return 0;
}
