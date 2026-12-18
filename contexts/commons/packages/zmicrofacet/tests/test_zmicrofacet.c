/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zmicrofacet/zmicrofacet.h"
#undef NDEBUG
#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

static const double pi = 3.14159265358979323846;
static uint64_t digest = UINT64_C(14695981039346656037);

static void record(double value)
{
    assert(isfinite(value));
    digest = (digest ^ (uint64_t)llround(value*1e6))*UINT64_C(1099511628211);
}

static zm_vec polar(double mu, double phi)
{
    double s = sqrt(1-mu*mu);
    return (zm_vec){s*cos(phi),s*sin(phi),mu};
}

/* Integrate in incident solid angle with extra azimuth samples near reflection. */
static void furnace(const zm_table *t, double m)
{
    enum { N = 320, P = 128 };
    zm_vec o = polar(m,0);
    zm_ggx a = {t->alpha,t->alpha};
    double single = 0, multi = 0, layered = 0;
    for (int j = 0; j < N; ++j) {
        double theta = (j+0.5)*pi/(2*N), v = cos(theta);
        double w = v*sin(theta)*pi/(2*N);
        multi += 2*pi*w*zm_ms(t,m,v,1);
        for (int k = 0; k < P; ++k) {
            double x = (k+0.5)/P;
            zm_vec i = polar(v,pi*(1-x*x*x));
            double dw = w*6*pi*x*x/P;
            single += dw*zm_single(a,o,i,1);
            layered += dw*zm_layer(t,o,i,1,0.3,0.2);
        }
    }
    assert(single > 0 && single < 1);
    assert(fabs(single-zm_albedo(t,m)) < 1e-3);
    assert(fabs(single+multi-1) < 1e-3);
    assert(layered > 0 && layered <= 1);
    record(single);
    record(multi);
}

static void physics(void)
{
    static const double mus[] = {0.01,0.05,0.2,0.55,0.9,1};
    zm_table t;
    for (int j = 1; j <= 20; ++j) {
        assert(zm_prepare(&t,j/20.0));
        assert(t.average > 0 && t.average < 1);
        for (size_t k = 0; k < sizeof mus/sizeof *mus; ++k)
            furnace(&t,mus[k]);
    }
    assert(fabs(zm_albedo(&t,1)-(1-log(2))) < 1e-10);
    double m = 1.0/1024;
    assert(fabs(zm_albedo(&t,m)-(1-m*log1p(1/m))) < 1e-10);
    assert(fabs(t.average-4*(1-log(2))/3) < 1e-5);
}

static void reciprocity(void)
{
    zm_ggx a = {0.13,0.75};
    zm_table t;
    assert(zm_prepare(&t,0.4));
    for (int j = 1; j < 100; ++j) {
        zm_vec o = polar(j/100.0,j), i = polar(1-j/100.0,2*j);
        assert(fabs(zm_single(a,o,i,0.4)-zm_single(a,i,o,0.4)) < 1e-10);
        assert(fabs(zm_ms(&t,o.z,i.z,0.8)-zm_ms(&t,i.z,o.z,0.8)) < 1e-10);
        double f = zm_layer(&t,o,i,0.7,0.2,0.1);
        assert(fabs(f-zm_layer(&t,i,o,0.7,0.2,0.1)) < 1e-10);
        record(f);
    }
}

static void visible(zm_ggx a, zm_vec o)
{
    enum { N = 512 };
    double mass = 0, moment = 0, sampled = 0;
    for (int j = 0; j < N; ++j) {
        double u = (j+0.5)/N, theta = u*pi/2;
        for (int k = 0; k < N; ++k) {
            double v = (k+0.5)/N;
            zm_vec h = polar(cos(theta),2*pi*v);
            double p = zm_pdf(a,o,h)*sin(theta)*pi*pi/(N*N);
            mass += p;
            moment += p*(h.x+h.z);
            assert(zm_sample(a,o,u,v,&h));
            assert(zm_pdf(a,o,h) > 0);
            sampled += (h.x+h.z)/(N*N);
        }
    }
    assert(fabs(mass-1) < 1e-3);
    assert(fabs(sampled-moment) < 1e-3);
    record(mass);
    record(sampled);
}

static void guards(void)
{
    zm_vec n = {0,0,1}, g = {1,0,0}, h = n;
    zm_ggx a = {0.3,0.5};
    zm_table t;
    assert(!zm_prepare(NULL,0.5) && !zm_prepare(&t,NAN));
    assert(zm_albedo(NULL,1) == 0 && zm_ms(NULL,1,1,1) == 0);
    assert(zm_layer(NULL,n,n,1,0,0) == 0);
    assert(!zm_sample(a,n,0,0,NULL) && !zm_sample(a,n,NAN,0,&h));
    assert(!zm_sample(a,g,0,0,&h) && h.z == 1);
    assert(zm_sample(a,h,0.5,0.2,&h) && zm_pdf(a,n,h) > 0);
    assert(zm_pdf(a,g,n) == 0 && zm_single(a,n,g,1) == 0);
    assert(zm_d_iso(NAN,n) == 0 && zm_g2(a,n,g) == 0);
    assert(zm_power(NAN,1) == 0 && zm_balance(1,INFINITY) == 0);
    assert(zm_schlick(NAN,1) == 0 && zm_conductor(1,NAN,1) == 0);
}

int main(void)
{
    guards();
    assert(fabs(zm_d_iso(0.5,(zm_vec){0,0,1})-4/pi) < 1e-14);
    assert(fabs(zm_conductor(1,2,3)-10.0/18) < 1e-14);
    assert(zm_conductor(0,2,3) == 1 && zm_schlick(0.5,0) == 0.03125);
    assert(zm_power(2,1) == 0.8 && zm_balance(2,1) == 2.0/3);
    assert(zm_power(DBL_MAX,DBL_MAX) == 0.5 && zm_balance(0,0) == 0.5);
    for (int j = 0; j <= 100; ++j) {
        double a = j, b = 100-j;
        assert(fabs(zm_balance(a,b)+zm_balance(b,a)-1) < 1e-14);
        assert(fabs(zm_power(a,b)+zm_power(b,a)-1) < 1e-14);
    }
    physics();
    reciprocity();
    visible((zm_ggx){0.05,0.05},polar(1,0));
    visible((zm_ggx){0.17,0.68},polar(0.01,0.7));
    assert(digest == UINT64_C(0x1113e85c2ee7e603));
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
