/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zcontrol/zcontrol.h"

#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

static uint64_t digest = UINT64_C(14695981039346656037);

static void record(double x)
{
    uint64_t v = (uint64_t)llround(x * 1e6);
    for (unsigned i = 0; i < 8; ++i) {
        digest = (digest ^ (v & 255)) * UINT64_C(1099511628211);
        v >>= 8;
    }
}

static struct zct_pid controller(void)
{
    return (struct zct_pid){.kp=8, .ki=4, .kd=4, .derivative_hz=10, .tracking_rate=5,
                            .out_min=-10, .out_max=10, .integral_min=-3, .integral_max=3};
}

static void spring(void)
{
    struct zct_pid c = controller();
    double x = 0, v = 0, peak = 0, force;
    assert(zct_pid_step(&c, 0, 0, .005, &force));
    for (int i = 0; i < 6000; ++i) {
        assert(zct_pid_step(&c, 1, x, .005, &force));
        if (i == 0) assert(c.derivative == 0);
        v += .005 * (force - 2*x - v);
        x += .005 * v;
        peak = fmax(peak, x);
        record(x);
    }
    printf("spring final %.8f peak %.6f\n", x, peak);
    assert(fabs(x - 1) < 1e-3 && peak < 1.1);
}

struct recovery { int settled; double overshoot; };

static struct recovery recovery(bool protected)
{
    struct zct_pid c = controller();
    c.kp = 2;
    c.kd = 0;
    c.out_max = 1;
    c.out_min = -1;
    double x = 0, integral = 0, u;
    struct recovery r = {};
    for (int i = -500; i < 60000; ++i) {
        double target = i < 0 ? 50 : 5.5;
        if (protected) {
            assert(zct_pid_step(&c, target, x, .01, &u));
            if (i < 0) assert(c.saturated && c.integral == 0);
        } else {
            integral += .01 * c.ki * (target - x);
            u = fmax(-1, fmin(1, c.kp * (target - x) + integral));
        }
        x += .01 * u;
        if (i >= 0) {
            r.overshoot = fmax(r.overshoot, x - target);
            if (fabs(x - target) > .01) r.settled = i + 1;
        }
        record(x);
    }
    return r;
}

static void tracking(void)
{
    struct recovery a = recovery(true), b = recovery(false);
    printf("recovery steps %d vs %d, peak excess %.6f vs %.6f\n",
           a.settled, b.settled, a.overshoot, b.overshoot);
    assert(a.settled < 400 && a.settled < b.settled && b.settled + 1000 < 60000);
    assert(a.overshoot < b.overshoot);
    struct zct_pid c = controller();
    c.integral = 2;
    double u;
    assert(zct_pid_step(&c, 1.1, 0, .01, &u));
    assert(u == 10 && c.saturated && fabs(c.integral - 1.96) < 1e-12);
}

static void smoothing(void)
{
    struct zct_lpf f = {5,0};
    double y;
    assert(zct_lpf_step(&f, 1, .001, &y));
    assert(fabs(y - (1 - exp(-.03141592653589793))) < 1e-15);
    for (int i = 0; i < 2000; ++i) {
        assert(zct_lpf_step(&f, 1 + (i%2 ? 1 : -1), .001, &y));
        if (i > 1000) assert(fabs(y - 1) < .02);
        record(y);
    }
    for (int i = 0; i < 1000; ++i) assert(zct_lpf_step(&f, 1, .001, &y));
    assert(fabs(y - 1) < 1e-12);
}

static void motion(void)
{
    struct zct_ss s = {.n=2, .m=1, .p=2, .A={{1,.125},{0,1}}, .B={{.0078125},{.125}},
                       .C={{1,0},{0,1}}, .D={{0},{2}}, .x={3,-1}};
    double u[4] = {2}, y[4];
    for (int i = 0; i < 64; ++i) {
        double t = i * .125;
        assert(zct_ss_step(&s, u, y));
        assert(y[0] == 3 - t + t*t && y[1] == -1 + 2*t + 4);
        assert(s.x[0] == y[0] + (y[1]-4)*.125 + .015625);
        record(s.x[0]);
    }
}

static struct zct_kf filter(void)
{
    return (struct zct_kf){.n=2, .m=1, .F={{1,.1},{0,1}}, .P={{1,0},{0,1}},
                           .Q={{1e-7,0},{0,1e-5}}, .H={{1,0}}, .R={{.25}}};
}

static void covariance(const struct zct_kf *k)
{
    assert(k->P[0][1] == k->P[1][0]);
    assert(k->P[0][0] > 0 && k->P[1][1] > 0);
    assert(k->P[0][0]*k->P[1][1] >= k->P[0][1]*k->P[1][0]);
}

static void estimate(void)
{
    struct zct_kf k = filter();
    uint32_t seed = 42;
    double raw = 0, filtered = 0;
    for (int i = 1; i <= 1000; ++i) {
        seed = seed * 1664525u + 1013904223u;
        double noise = (seed * 0x1p-32 - .5) * sqrt(3);
        double truth = .2*i, z[4] = {truth + noise}, v[4];
        assert(zct_kf_predict(&k));
        covariance(&k);
        double expected = z[0] - k.x[0];
        assert(zct_kf_update(&k, z, v));
        assert(v[0] == expected);
        covariance(&k);
        double e = k.x[0] - truth;
        raw += noise*noise;
        filtered += e*e;
        record(k.x[0]);
    }
    printf("RMS %.6f vs raw %.6f m\n", sqrt(filtered/1000), sqrt(raw/1000));
    assert(filtered < .25*raw);
}

static void multivariate(void)
{
    struct zct_kf k = filter();
    k.m = 2;
    k.H[1][1] = 1;
    k.R[0][0] = k.R[1][1] = 1;
    k.R[0][1] = k.R[1][0] = .5;
    double z[4] = {1,2}, v[4];
    assert(zct_kf_update(&k, z, v));
    assert(fabs(k.x[0] - 4./15) < 1e-14 && fabs(k.x[1] - 14./15) < 1e-14);
    assert(fabs(k.P[0][0] - 7./15) < 1e-14 && fabs(k.P[0][1] - 2./15) < 1e-14);
    covariance(&k);
    k.R[0][1] = k.R[1][0] = 1;
    assert(!zct_kf_update(&k, z, v));
    assert(v[0] == 0 && v[1] == 0);
    k = filter();
    k.m = 2;
    k.H[1][0] = 1;
    k.R[0][0] = k.R[1][1] = DBL_MIN;
    assert(!zct_kf_update(&k, z, v)); /* S rounds to rank one. */
}

static void invalid_time(void)
{
    struct zct_lpf f = {1,2};
    struct zct_pid c = controller();
    double bad[] = {0,-1,NAN,INFINITY};
    for (unsigned i = 0; i < 4; ++i) {
        double y = 9;
        assert(!zct_pid_step(&c, 1, 0, bad[i], &y));
        assert(y == 0 && !c.initialized);
        y = 9;
        assert(!zct_lpf_step(&f, 3, bad[i], &y));
        assert(y == 0 && f.value == 2);
    }
    double y = 1;
    assert(!zct_pid_step(&c, NAN, 0, .1, &y));
    assert(y == 0);
}

static void invalid_matrix(void)
{
    double z[4] = {1}, y[4] = {1,2,3,4};
    struct zct_ss s = {.n=1, .m=1, .p=2, .x={1}, .C={{1},{NAN}}};
    assert(!zct_ss_step(&s, z, y));
    for (unsigned i = 0; i < 4; ++i) assert(y[i] == 0);
    assert(s.x[0] == 1);
    s.n = 9;
    assert(!zct_ss_step(&s, z, y));
    struct zct_kf k = filter();
    k.R[0][0] = 0;
    y[0] = 2;
    assert(!zct_kf_update(&k, z, y));
    assert(y[0] == 0 && k.P[0][0] == 1);
    k = filter();
    k.Q[1][1] = -1;
    assert(!zct_kf_predict(&k));
    k = filter();
    k.P[0][1] = NAN;
    assert(!zct_kf_update(&k, z, y));
    k.n = 7;
    assert(!zct_kf_predict(&k));
}

int main(void)
{
    setbuf(stdout, NULL);
    spring();
    tracking();
    smoothing();
    motion();
    estimate();
    multivariate();
    invalid_time();
    invalid_matrix();
    printf("FNV-1a-64 %016" PRIx64 "\n", digest);
}
