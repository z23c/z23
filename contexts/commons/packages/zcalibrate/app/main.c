/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zcalibrate/zcalibrate.h"

#include <math.h>
#include <stdio.h>

static double decay(double x, const double *p, void *context)
{
    (void)context;
    return p[1] > 0 ? p[0] * exp(-x / p[1]) + p[2] : NAN;
}

int main(void)
{
    enum { N = 51 };
    double x[N], y[N], a[N*3];
    zcal_data d = {N, x, y, NULL};
    zcal_fit fit;
    for (size_t i = 0; i < N; ++i) {
        x[i] = (double)i / (N - 1);
        a[3*i] = 1;
        a[3*i+1] = x[i];
        a[3*i+2] = x[i] * x[i];
        y[i] = 2.5 - 1.2*x[i] + 0.4*x[i]*x[i];
    }
    if (!zcal_fit_linear(d, a, 3, &fit)) return 1;
    printf("quadratic %.10g %.10g %.10g\n", fit.params[0], fit.params[1], fit.params[2]);
    const double truth[] = {5, 0.25, 1.2}, start[] = {3, 0.5, 0};
    for (size_t i = 0; i < N; ++i) y[i] = decay(x[i], truth, NULL);
    if (!zcal_fit_lm(d, decay, NULL, start, 3, 100, &fit)) return 1;
    printf("decay A=%.10g tau=%.10g C=%.10g R2=%.10g iterations=%zu\n",
           fit.params[0], fit.params[1], fit.params[2], fit.r_squared, fit.iterations);
    for (size_t i = 0; i < N; ++i) y[i] = sin(x[i]);
    zcal_point q;
    if (!zcal_rom_poly_fit(d, 4, &fit) || !zcal_rom_poly_eval(&fit, 1.5, &q)) return 1;
    printf("sine ROM on [%g, %g] max observed error %.8g\n",
           fit.evidence.x_min, fit.evidence.x_max, fit.evidence.max_abs_error);
    printf("x=1.5 estimate %.9g extrapolated=%s\n", q.value, q.extrapolated ? "true" : "false");
    return q.extrapolated ? 0 : 1;
}
