/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zhairbrdf/zhairbrdf.h"
#undef NDEBUG
#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

static const double pi = 3.14159265358979323846;
static uint64_t digest = UINT64_C(14695981039346656037);
static uint32_t state = 917;

static double uniform(void)
{
    state = state*1664525u+1013904223u;
    return (state+0.5)/4294967296.0;
}

static void record(double x)
{
    digest = (digest ^ (uint64_t)llround(x*1e6))*UINT64_C(1099511628211);
}

static zhair_rgb integrate(const zhair_model *m, zhair_dir wi, bool clear)
{
    enum { nt = 160, np = 128 };
    double pdf = 0;
    zhair_rgb sum = {0};
    for (int j = 0; j < nt; ++j) {
        double t = pi*((j+0.5)/nt-0.5);
        double dw = cos(t)*2*pi*pi/(nt*np);
        for (int k = 0; k < np; ++k) {
            zhair_dir wo = {sin(t),pi*(2*(k+0.5)/np-1)};
            zhair_result r;
            assert(zhair_eval(m,wi,wo,&r));
            pdf += dw*r.pdf;
            for (int c = 0; c < 3; ++c) sum.c[c] += dw*r.value.c[c];
        }
    }
    assert(fabs(pdf-1) < 0.001);
    record(pdf);
    for (int c = 0; c < 3; ++c) {
        assert(sum.c[c] <= 1.001 && sum.c[c] > (clear ? 0.999 : 0));
        record(sum.c[c]);
    }
    return sum;
}

static void compare(const zhair_model *m, zhair_dir wi, zhair_rgb expected)
{
    enum { count = 60000 };
    zhair_rgb sum = {0};
    for (int j = 0; j < count; ++j) {
        double u[4];
        for (int k = 0; k < 4; ++k) u[k] = uniform();
        zhair_sample s;
        zhair_result r;
        assert(zhair_draw(m,wi,u,&s));
        assert(zhair_eval(m,wi,s.wo,&r));
        assert(r.pdf > 0 && r.pdf == s.result.pdf);
        for (int c = 0; c < 3; ++c) sum.c[c] += s.result.value.c[c]/r.pdf/count;
    }
    for (int c = 0; c < 3; ++c) {
        assert(fabs(sum.c[c]-expected.c[c]) < 0.008);
        record(sum.c[c]);
    }
}

static void reciprocity(const zhair_model *m)
{
    for (int j = 0; j < 1024; ++j) {
        zhair_dir a = {2*uniform()-1,pi*(2*uniform()-1)};
        zhair_dir b = {2*uniform()-1,pi*(2*uniform()-1)};
        zhair_result f, g;
        assert(zhair_eval(m,a,b,&f) && zhair_eval(m,b,a,&g));
        for (int k = 0; k < 3; ++k)
            assert(fabs(f.value.c[k]-g.value.c[k]) < 1e-8);
    }
}

static void pigments(zhair_params a)
{
    zhair_model m;
    zhair_rgb prev[4] = {0};
    for (int j = 0; j < 5; ++j) {
        zhair_rgb w[4];
        assert(zhair_melanin(j*0.2,j*0.1,&a.sigma));
        assert(zhair_init(&m,a));
        assert(zhair_attenuation(&m,0.3,w));
        for (int c = 0; c < 3; ++c) {
            assert(w[0].c[c] == w[0].c[0]);
            if (j) {
                assert(w[0].c[c] == prev[0].c[c]);
                assert(w[1].c[c] < prev[1].c[c] && w[2].c[c] < prev[2].c[c]);
            }
            record(w[1].c[c]);
        }
        for (int p = 0; p < 4; ++p) prev[p] = w[p];
    }
}

static void guards(zhair_model *m)
{
    zhair_rgb a = {{1,0.5,0.25}};
    assert(zhair_albedo(a,0,&a));
    assert(a.c[0] == 0 && fabs(a.c[2]-4*a.c[1]) < 1e-15);
    assert(!zhair_albedo(a,0,&a) && !zhair_melanin(DBL_MAX,0,&a));
    assert(!zhair_melanin(0,NAN,&a) && !zhair_melanin(0,0,NULL));
    assert(!zhair_init(NULL,m->params));
    zhair_dir w = {0,0};
    zhair_sample s;
    double u[4] = {0};
    assert(!zhair_draw(m,w,NULL,&s) && !zhair_draw(m,w,u,NULL));
    assert(zhair_draw(m,w,u,&s));
    u[2] = NAN;
    assert(!zhair_draw(m,w,u,&s));
    assert(!zhair_eval(m,w,(zhair_dir){NAN,0},&s.result));
    assert(!zhair_eval(NULL,w,w,&s.result) && !zhair_eval(m,w,w,NULL));
    assert(isnan(zhair_m(2,0,1)) && isnan(zhair_logistic(0,0)));
    assert(zhair_i0e(0) == 1 && zhair_i0e(DBL_MAX) > 0);
    assert(fabs(zhair_i0e(1)-0.4657596075936404) < 1e-15);
    assert(fabs(zhair_m(0,0,1e-10)*sqrt(2*pi*1e-10)-1) < 1e-9);
}

static void endpoints(zhair_params a)
{
    zhair_model m;
    a.beta_n = 0.01;
    a.h = 1;
    assert(zhair_init(&m,a));
    for (int j = 0; j < 2; ++j) {
        double u[] = {0,0.3,0.4,j*0.5};
        zhair_sample s;
        assert(zhair_draw(&m,(zhair_dir){0,0},u,&s));
        assert(isfinite(s.wo.phi) && isfinite(s.result.pdf) && s.result.pdf > 0);
    }
    a.beta_n = 0.5;
    a.h = 0;
    a.eta = 1.01;
    a.alpha = 0.12;
    assert(zhair_init(&m,a));
    integrate(&m,(zhair_dir){sin(pi*(0.5/256-0.5)),0},true);
}

int main(void)
{
    zhair_params a = {.eta=1.55,.h=0.35,.alpha=0.035,.beta_m=0.12,.beta_n=0.35};
    zhair_model m;
    zhair_dir wi = {0.31,-0.9};
    assert(zhair_init(&m,a));
    guards(&m);
    endpoints(a);
    integrate(&m,wi,true);
    integrate(&m,(zhair_dir){-0.88,2.1},true);
    a.beta_m = a.beta_n = 0.85;
    assert(zhair_init(&m,a));
    integrate(&m,wi,true);
    a.beta_m = 0.32;
    a.beta_n = 0.43;
    pigments(a);
    assert(zhair_melanin(0.28,0.09,&a.sigma));
    assert(zhair_init(&m,a));
    reciprocity(&m);
    compare(&m,wi,integrate(&m,wi,false));
    printf("%016" PRIx64 "\n",digest);
    return 0;
}
