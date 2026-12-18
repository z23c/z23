/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zmip_internal.h"

#include <math.h>

static double zmip_sinc(double x)
{
    double pix;
    if (x == 0.0) return 1.0;
    pix = 3.14159265358979323846 * x;
    return sin(pix) / pix;
}

/* I0(x) = sum ((x/2)^k / k!)^2. Fixed term count keeps the sum stable. */
static double zmip_bessel_i0(double x)
{
    double half = x * 0.5;
    double sum = 1.0;
    double term = 1.0;
    int k;
    for (k = 1; k <= 40; k++) {
        term *= half / (double)k;
        term *= half / (double)k;
        sum += term;
    }
    return sum;
}

static double zmip_kaiser_window(double t, double beta)
{
    double r;
    if (t >= 1.0) return 0.0;
    r = sqrt(1.0 - t * t);
    return zmip_bessel_i0(beta * r) / zmip_bessel_i0(beta);
}

double zmip_lanczos2(double x)
{
    double ax = fabs(x);
    if (ax >= 2.0) return 0.0;
    return zmip_sinc(x) * zmip_sinc(x * 0.5);
}

double zmip_kaiser_sinc(double x, double beta)
{
    double ax = fabs(x);
    if (ax >= 2.0) return 0.0;
    return zmip_sinc(x) * zmip_kaiser_window(ax * 0.5, beta);
}
