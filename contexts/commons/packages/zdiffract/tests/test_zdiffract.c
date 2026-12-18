/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zdiffract/zdiffract.h"
#undef NDEBUG
#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

static const double pi = 3.14159265358979323846;

static void integrals(void)
{
    double c, s, a, b;
    assert(zd_fresnel(0, &c, &s) && c == 0 && s == 0);
    assert(zd_fresnel(1, &c, &s));
    assert(fabs(c-0.779893400376823) < 1e-13);
    assert(fabs(s-0.438259147390355) < 1e-13);
    assert(zd_fresnel(1.5, &c, &s));
    assert(fabs(c-0.445261176039822) < 1e-13);
    assert(fabs(s-0.697504960082093) < 1e-13);
    assert(zd_fresnel(100, &c, &s));
    assert(fabs(c-0.499999898678818) < 1e-13);
    assert(fabs(s-0.496816901147838) < 1e-13);
    assert(zd_fresnel(400, &c, &s));
    assert(fabs(c-0.5) < 1e-3 && fabs(s-0.5) < 1e-3);
    assert(zd_fresnel(DBL_MAX, &c, &s) && c == 0.5 && s == 0.5);
    for (int i = 0; i <= 128; ++i) {
        double x = i/16.0, h = 2e-6;
        assert(zd_fresnel(x, &c, &s) && zd_fresnel(-x, &a, &b));
        assert(c == -a && s == -b);
        assert(zd_fresnel(x+h, &c, &s) && zd_fresnel(x-h, &a, &b));
        assert(fabs((c-a)/(2*h)-cos(pi*x*x/2)) < 1e-8);
        assert(fabs((s-b)/(2*h)-sin(pi*x*x/2)) < 1e-8);
    }
}

static void edge(void)
{
    zd_field z;
    double p;
    assert(zd_knife(-1e7, &z, &p) && fabs(p-1) < 1e-7);
    assert(zd_knife(-1.2, &z, &p) && p > 1.3);
    assert(zd_knife(0, &z, &p) && p == 0.25);
    assert(fabs(10*log10(p)+6.020599913279624) < 1e-10);
    for (int i = 1; i <= 2048; ++i) {
        double last = p;
        assert(zd_knife(i/16.0, &z, &p) && p > 0 && p < last);
    }
}

static void barriers(void)
{
    double d = 1, f = 171.5, loss;
    assert(zd_barrier(&d, 1, 343, &f, 1, ZD_MAEKAWA, &loss));
    assert(fabs(loss-10*log10(23)) < 1e-12);
    assert(zd_barrier(&d, 1, 343, &f, 1, ZD_KURZE_ANDERSON, &loss));
    assert(fabs(loss-5-20*log10(sqrt(2*pi)/tanh(sqrt(2*pi)))) < 1e-12);
    double path[] = {0.1, 0.2}, hz[] = {125, 500, 2000}, db[3], single[3], zero = 0;
    for (int m = 0; m < 2; ++m) {
        assert(zd_barrier(NULL, 0, 343, hz, 3, m, db));
        assert(db[0] == 0 && db[1] == 0 && db[2] == 0);
        assert(zd_barrier(&zero, 1, 343, hz, 3, m, db));
        assert(fabs(db[0]-(m ? 5 : 10*log10(3))) < 1e-12);
        assert(zd_barrier(path, 1, 343, hz, 3, m, single));
        assert(zd_barrier(path, 2, 343, hz, 3, m, db));
        assert(db[0] < db[1] && db[1] < db[2]);
        for (int j = 0; j < 3; ++j) assert(db[j] > single[j]);
    }
}

static void wedge(void)
{
    zd_field z, r;
    assert(zd_transition(0, &z) && z.re == 0 && z.im == 0);
    assert(zd_transition(1, &z));
    assert(fabs(z.re-0.809525481747409) < 1e-12);
    assert(fabs(z.im-0.232199390055265) < 1e-12);
    assert(zd_transition(1e12, &z) && hypot(z.re-1, z.im) < 1e-10);
    assert(zd_wedge(1.5*pi, 0.5, 0, 10, 2, ZD_SOFT, &z));
    assert(hypot(z.re, z.im) < 1e-14);
    assert(zd_wedge(1.5*pi, 0.5, 0, 10, 2, ZD_RIGID, &z));
    assert(hypot(z.re, z.im) > 0.01);
    assert(zd_wedge(1.5*pi, 0, 0.5, 10, 2, ZD_RIGID, &r));
    assert(hypot(z.re-r.re, z.im-r.im) < 1e-14);
    assert(zd_wedge(2*pi, 0, pi, 10, 2, ZD_RIGID, &z));
}

static void slits(void)
{
    double p, q;
    assert(zd_far_slits(0, 2, 0, 1, &p) && p == 1);
    assert(zd_far_slits(0.5, 2, 0, 1, &p) && p < 1e-28);
    assert(zd_far_slits(0.125, 2, 4, 1, &p) && p < 1e-28);
    assert(zd_slits(0, 2, 0, 1, 2, &p));
    assert(fabs(p-2*(pow(0.779893400376823, 2)+pow(0.438259147390355, 2))) < 1e-12);
    assert(zd_slits(0, 1, 1, 1, 2, &q) && fabs(q-p) < 1e-14);
    assert(zd_slits(1, 1, 3, 1, 2, &p) && zd_slits(-1, 1, 3, 1, 2, &q));
    assert(p > 0 && fabs(p-q) < 1e-14);
    assert(zd_slits(1, 1e-20, 0, 2, 1, &p) && fabs(p/5e-41-1) < 1e-13);
}

static void guards(void)
{
    double f[] = {1, NAN}, db[] = {42, 43}, path[] = {DBL_MAX, DBL_MAX};
    zd_field z;
    assert(!zd_fresnel(1, NULL, db) && !zd_fresnel(1, db, db));
    assert(!zd_fresnel(NAN, db, db+1) && !zd_knife(0, &z, &z.im));
    assert(!zd_transition(-1, &z) && !zd_transition(1, NULL));
    assert(!zd_wedge(pi, 1, 2, DBL_MAX, 2, ZD_RIGID, &z));
    assert(!zd_barrier(NULL, 0, 343, f, 2, ZD_MAEKAWA, db) && db[0] == 42);
    assert(!zd_barrier(path, 2, 343, f, 1, ZD_MAEKAWA, db));
    assert(!zd_barrier(NULL, 0, 343, f, 1, ZD_MAEKAWA, f));
    assert(!zd_barrier(NULL, 0, 343, f, SIZE_MAX, ZD_MAEKAWA, db));
    assert(!zd_slits(NAN, 1, 0, 1, 2, db) && !zd_far_slits(2, 1, 0, 1, db));
}

int main(void)
{
    integrals();
    edge();
    barriers();
    wedge();
    slits();
    guards();
    uint64_t digest = UINT64_C(14695981039346656037);
    for (int i = -128; i <= 128; ++i) {
        zd_field z;
        double p;
        assert(zd_knife(i/16.0, &z, &p));
        digest = (digest ^ (uint64_t)llround(p*1e9))*UINT64_C(1099511628211);
    }
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
