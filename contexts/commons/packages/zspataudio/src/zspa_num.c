/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zspa_internal.h"

#include <math.h>

double zspa_pi(void)
{
    return 0x1.921fb54442d18p+1;
}

double zspa_add(double a, double b)
{
    volatile double r = a + b;
    return r;
}

double zspa_sub(double a, double b)
{
    volatile double r = a - b;
    return r;
}

double zspa_mul(double a, double b)
{
    volatile double r = a * b;
    return r;
}

double zspa_div(double a, double b)
{
    volatile double r = a / b;
    return r;
}

double zspa_abs(double a)
{
    return a < 0 ? zspa_sub(0, a) : a;
}

int zspa_finite(double x)
{
    return isfinite(x) ? 1 : 0;
}

double zspa_clamp(double x, double lo, double hi)
{
    if (x < lo) return lo;
    if (x > hi) return hi;
    return x;
}

double zspa_sqrt(double x)
{
    volatile double r;
    if (!(x >= 0) || !zspa_finite(x)) return 0;
    r = sqrt(x);
    return r;
}

double zspa_cos(double x)
{
    return cos(x);
}

double zspa_log10(double x)
{
    volatile double r;
    if (!(x > 0) || !zspa_finite(x)) return 0;
    r = log10(x);
    return r;
}

static double exp_series(double x)
{
    double term = 1;
    double sum = 1;
    int i;
    for (i = 1; i <= 14; ++i) {
        term = zspa_div(zspa_mul(term, x), (double)i);
        sum = zspa_add(sum, term);
    }
    return sum;
}

double zspa_exp(double x)
{
    int n = 0;
    double sum;
    if (!zspa_finite(x)) return 0;
    if (x == 0) return 1;
    if (x > 0) x = 0;
    if (x < -40) return 0;
    while (x < -0.5 && n < 8) {
        x = zspa_mul(x, 0.5);
        n++;
    }
    sum = exp_series(x);
    while (n > 0) {
        sum = zspa_mul(sum, sum);
        n--;
    }
    return sum;
}

int zspa_v3_ok(zspa_v3 v)
{
    return zspa_finite(v.x) && zspa_finite(v.y) && zspa_finite(v.z);
}

double zspa_dot(zspa_v3 a, zspa_v3 b)
{
    double s = zspa_mul(a.x, b.x);
    s = zspa_add(s, zspa_mul(a.y, b.y));
    return zspa_add(s, zspa_mul(a.z, b.z));
}

zspa_v3 zspa_cross(zspa_v3 a, zspa_v3 b)
{
    zspa_v3 r;
    r.x = zspa_sub(zspa_mul(a.y, b.z), zspa_mul(a.z, b.y));
    r.y = zspa_sub(zspa_mul(a.z, b.x), zspa_mul(a.x, b.z));
    r.z = zspa_sub(zspa_mul(a.x, b.y), zspa_mul(a.y, b.x));
    return r;
}

zspa_v3 zspa_sub3(zspa_v3 a, zspa_v3 b)
{
    zspa_v3 r;
    r.x = zspa_sub(a.x, b.x);
    r.y = zspa_sub(a.y, b.y);
    r.z = zspa_sub(a.z, b.z);
    return r;
}

double zspa_length(zspa_v3 v)
{
    return hypot(hypot(v.x, v.y), v.z);
}

int zspa_unit(zspa_v3 v, zspa_v3 *out)
{
    double n = zspa_length(v);
    if (!out || !(n > 1e-15)) return 0;
    out->x = zspa_div(v.x, n);
    out->y = zspa_div(v.y, n);
    out->z = zspa_div(v.z, n);
    return 1;
}
