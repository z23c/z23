/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zcalibrate/zcalibrate.h"

#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum { N = 81 };
static uint64_t digest = UINT64_C(14695981039346656037);

static void check(bool ok, int line)
{
    if (ok) return;
    fprintf(stderr, "zcalibrate failed at line %d\n", line);
    exit(1);
}
#define CHECK(expr) check((expr), __LINE__)

static void record(double v)
{
    CHECK(isfinite(v) && fabs(v) < 1e8);
    uint64_t bits = (uint64_t)llround(v * 1e9);
    for (unsigned i = 0; i < 8; ++i) {
        digest ^= bits & 255;
        digest *= UINT64_C(1099511628211);
        bits >>= 8;
    }
}

static void cleared(const zcal_fit *fit)
{
    unsigned char zero[sizeof *fit] = {0};
    CHECK(memcmp(fit, zero, sizeof zero) == 0);
}

static void quadratic(void)
{
    double x[N], a[N*3], y[N], w[N];
    for (size_t i = 0; i < N; ++i) {
        x[i] = (double)i/20 - 2;
        a[3*i] = 1;
        a[3*i+1] = x[i];
        a[3*i+2] = x[i]*x[i];
        y[i] = 2.5 - 1.2*x[i] + 0.4*x[i]*x[i];
        w[i] = 1 + i%5;
    }
    zcal_data d = {N, x, y, w};
    zcal_fit f;
    CHECK(zcal_fit_linear(d, a, 3, &f));
    const double expected[] = {2.5, -1.2, 0.4};
    for (size_t j = 0; j < 3; ++j) {
        CHECK(fabs(f.params[j] - expected[j]) < 1e-10);
        record(f.params[j]);
    }
    CHECK(f.evidence.x_min == -2 && f.evidence.x_max == 2);
    for (size_t i = 0; i < N; ++i) a[3*i+2] = x[i];
    CHECK(!zcal_fit_linear(d, a, 3, &f));
    cleared(&f);
    a[2] += 1e-9;
    CHECK(!zcal_fit_linear(d, a, 3, &f));
    cleared(&f);
}

static void weighted(void)
{
    double x[] = {2, 1, 99}, a[] = {1, 1, 1}, y[] = {0, 4, 100}, w[] = {1, 3, 0};
    zcal_data d = {3, x, y, w};
    zcal_fit f;
    CHECK(zcal_fit_linear(d, a, 1, &f));
    CHECK(f.params[0] == 3 && f.rss == 12 && f.rms == sqrt(3));
    CHECK(f.evidence.x_min == 1 && f.evidence.x_max == 2);
    CHECK(f.evidence.residual_min == -1 && f.evidence.residual_max == 3);
    CHECK(f.evidence.max_abs_error == 3 && f.r_squared == 0);
    record(f.rms);
    zcal_data extreme = {2, x, (double[]){1,0}, (double[]){1,1e20}};
    CHECK(zcal_fit_linear(extreme, (double[]){1e10,1}, 1, &f));
    CHECK(fabs(f.r_squared - 0.5) < 1e-12);
    w[1] = -1;
    CHECK(!zcal_fit_linear(d, a, 1, &f));
    cleared(&f);
    w[1] = INFINITY;
    CHECK(!zcal_fit_linear(d, a, 1, &f));
    w[1] = 1;
    y[1] = NAN;
    CHECK(!zcal_fit_linear(d, a, 1, &f));
    y[1] = 4;
    a[0] = INFINITY;
    CHECK(!zcal_fit_linear(d, a, 1, &f));
    d.n = 1;
    CHECK(!zcal_fit_linear(d, a, 2, &f));
    cleared(&f);
}

static double decay(double t, const double *p, void *context)
{
    (void)context;
    return p[1] > 0 ? p[0]*exp(-t/p[1]) + p[2] : NAN;
}

static double singular(double t, const double *p, void *context)
{
    (void)context;
    return (p[0] + p[1])*t;
}

static void nonlinear(void)
{
    double x[N], y[N], matrix[3*N];
    const double truth[] = {5, 0.25, 1.2}, start[] = {3, 0.5, 0};
    for (size_t i = 0; i < N; ++i) {
        x[i] = (double)i/(N-1);
        y[i] = decay(x[i], truth, NULL);
    }
    zcal_data d = {N, x, y, NULL};
    zcal_fit f;
    CHECK(zcal_fit_lm(d, decay, NULL, start, 3, 100, &f));
    CHECK(f.converged && f.iterations > 1 && f.iterations <= 100);
    CHECK(f.r_squared > 0.999999 && f.rss < 1e-14 && f.rms < 1e-7);
    CHECK(f.evidence.max_abs_error < 1e-7);
    for (size_t j = 0; j < 3; ++j) {
        CHECK(fabs(f.params[j] - truth[j]) < 1e-7);
        record(f.params[j]);
    }
    CHECK(zcal_sensitivity(&f, decay, NULL, x, N, matrix, 3*N));
    for (size_t i = 0; i < N; ++i) {
        double fraction = (y[i]-1.2)/y[i];
        CHECK(fabs(matrix[3*i]-fraction) < 1e-7);
        CHECK(fabs(matrix[3*i+1]-fraction*x[i]/0.25) < 1e-7);
        CHECK(fabs(matrix[3*i+2]-1.2/y[i]) < 1e-7);
        record(matrix[3*i+1]);
    }
    double queries[] = {0, 2};
    CHECK(!zcal_sensitivity(&f, decay, NULL, queries, 2, matrix, 6));
    for (size_t j = 0; j < 6; ++j) CHECK(matrix[j] == 0);
    CHECK(!zcal_fit_lm(d, decay, NULL, start, 3, 1, &f));
    cleared(&f);
    CHECK(!zcal_fit_lm(d, singular, NULL, start, 2, 100, &f));
    cleared(&f);
    CHECK(!zcal_fit_lm(d, decay, NULL, (double[]){1,-1,2}, 3, 100, &f));
    cleared(&f);
    d.n = 2;
    CHECK(!zcal_fit_lm(d, decay, NULL, start, 3, 100, &f));
}

static double scaled(double x, const double *p, void *context)
{
    (void)x;
    return p[0] * *(const double *)context;
}

static double cubic(double x, const double *p, void *context)
{
    (void)x;
    (void)context;
    return p[0]*p[0]*p[0];
}

static double runaway(double x, const double *p, void *context)
{
    (void)x;
    (void)context;
    return exp(-p[0]);
}

static double redundant(double x, const double *p, void *context)
{
    (void)context;
    double q = (p[0] - 10000) + p[1];
    return q + x*q*q*q;
}

static void convergence(void)
{
    double x[] = {0, 1}, y[] = {1, 1}, initial = 0, scale = 1e15;
    zcal_data d = {2, x, y, NULL};
    zcal_fit f;
    CHECK(zcal_fit_lm(d, scaled, &scale, &initial, 1, 50, &f));
    CHECK(f.rms < 1e-12 && fabs(f.params[0]*scale - 1) < 1e-12);
    zcal_point q;
    CHECK(!zcal_rom_poly_eval(&f, 0.5, &q));
    y[0] = y[1] = 0;
    CHECK(!zcal_fit_lm(d, redundant, NULL, (double[]){10000, 0}, 2, 10, &f));
    cleared(&f);
    CHECK(!zcal_fit_lm(d, cubic, NULL, &initial, 1, 10, &f));
    cleared(&f);
    CHECK(!zcal_fit_lm(d, runaway, NULL, &initial, 1, 150, &f));
    cleared(&f);
}

static void rom(void)
{
    double x[N], y[N];
    for (size_t i = 0; i < N; ++i) {
        x[i] = (double)i/(N-1);
        y[i] = sin(x[i]);
    }
    zcal_data d = {N, x, y, NULL};
    zcal_fit f;
    zcal_point q;
    CHECK(zcal_rom_poly_fit(d, 4, &f));
    double maximum = 0;
    for (size_t i = 0; i < N; ++i) {
        CHECK(zcal_rom_poly_eval(&f, x[i], &q) && !q.extrapolated);
        maximum = fmax(maximum, fabs(q.value-y[i]));
        record(q.value);
    }
    CHECK(maximum == f.evidence.max_abs_error && maximum < 1e-4);
    CHECK(zcal_validate_point(&f, 1.5, &q) && q.extrapolated);
    CHECK(zcal_rom_poly_eval(&f, -0.01, &q) && q.extrapolated);
    CHECK(!zcal_rom_poly_eval(&f, INFINITY, &q));
    CHECK(q.value == 0 && !q.extrapolated);
    CHECK(!zcal_rom_poly_fit(d, 0, &f));
    cleared(&f);
    CHECK(!zcal_rom_poly_fit(d, 7, &f));
    x[0] = NAN;
    CHECK(!zcal_rom_poly_fit(d, 4, &f));
    cleared(&f);
}

int main(void)
{
    quadratic();
    weighted();
    nonlinear();
    convergence();
    rom();
    printf("zcalibrate FNV-1a-64 %016" PRIx64 "\n", digest);
    return 0;
}
