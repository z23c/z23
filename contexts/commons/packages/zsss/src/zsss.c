/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zsss/zsss.h"

#include <float.h>
#include <math.h>
#include <stdint.h>

static bool positive(double x)
{
    return isfinite(x) && x > 0;
}

static bool nonnegative(double x)
{
    return isfinite(x) && x >= 0;
}

double zsss_scale(double a)
{
    if (!nonnegative(a) || a > 1) return NAN;
    return 1.9 - a + 3.5 * (a - 0.8) * (a - 0.8);
}

/* Saturate very large optical distances before taking exponentials. */
static double ratio(double x, double d)
{
    if (d < 1 && x > 8192 * d) return 8192;
    return fmin(x / d, 8192);
}

double zsss_profile(double a, double r, double d)
{
    if (!positive(r) || !positive(d) || !nonnegative(a) || a > 1) return NAN;
    if (a == 0) return 0;
    const double pi = 3.14159265358979323846;
    double x = ratio(r, d);
    /* Factor out the slower exponential to preserve the tail at small d. */
    double y = log(a) - log(8 * pi) - log(d) - log(r)
             - x / 3 + log1p(exp(-2 * x / 3));
    if (y > log(DBL_MAX)) return NAN;
    return exp(y);
}

static double cumulative(double x)
{
    return -0.25 * expm1(-x) - 0.75 * expm1(-x / 3);
}

double zsss_cdf(double r, double d)
{
    if (!nonnegative(r) || !positive(d)) return NAN;
    return cumulative(ratio(r, d));
}

double zsss_sample(double u, double d)
{
    if (!nonnegative(u) || u >= 1 || !positive(d)) return NAN;
    double x;
    if (u < 0.125) {
        /* Avoid subtracting nearly equal numbers in the cubic solution. */
        x = 2 * u;
        for (int i = 0; i < 4; ++i)
            x += 4 * (u - cumulative(x)) / (exp(-x) + exp(-x / 3));
    } else {
        /* t = exp(-x/3) solves t^3 + 3t = 4(1-u). */
        double t = 2 * sinh(asinh(2 * (1 - u)) / 3);
        x = -3 * log(t);
    }
    if (x > 1 && d > DBL_MAX / x) return NAN;
    return d * x;
}

double zsss_transmission(double extinction, double thickness)
{
    if (!nonnegative(extinction) || !nonnegative(thickness)) return NAN;
    if (extinction > 1 && thickness > 800 / extinction) return 0;
    return exp(-extinction * thickness);
}

/* Integrate a unit-mass symmetric exponential over a pixel. */
static double lobe(size_t i, double rate)
{
    if (!i) return -expm1(-0.5 * rate);
    return -0.5 * exp(-((double)i - 0.5) * rate) * expm1(-rate);
}

bool zsss_kernel(zsss_rgb *w, size_t capacity, size_t radius, zsss_rgb d)
{
    if (!w || radius >= capacity || radius >= SIZE_MAX / sizeof(*w)) return false;
    for (int c = 0; c < 3; ++c)
        if (!positive(d.c[c])) return false;
    for (int c = 0; c < 3; ++c) {
        double rate = ratio(1, d.c[c]);
        double sum = 0;
        for (size_t i = 0; i <= radius; ++i) {
            double v = 0.25 * lobe(i, rate) + 0.75 * lobe(i, rate / 3);
            w[i].c[c] = v;
            sum += i ? 2 * v : v;
        }
        for (size_t i = 0; i <= radius; ++i) w[i].c[c] /= sum;
    }
    return true;
}

static bool overlap(const void *a, size_t na, const void *b, size_t nb)
{
    uintptr_t x = (uintptr_t)a, y = (uintptr_t)b;
    return x <= y ? y - x < na : x - y < nb;
}

static bool valid_planes(zsss_rgb *out, zsss_rgb *tmp, const zsss_rgb *in,
                         const double *z, size_t n, const zsss_rgb *w, size_t k)
{
    size_t bytes = n * sizeof(*out);
    if (overlap(out, bytes, tmp, bytes)) return false;
    const zsss_rgb *writes[] = {out, tmp};
    for (int i = 0; i < 2; ++i) {
        if (overlap(writes[i], bytes, in, bytes) ||
            overlap(writes[i], bytes, w, k * sizeof(*w)) ||
            (z && overlap(writes[i], bytes, z, n * sizeof(*z)))) return false;
    }
    for (size_t i = 0; i < n; ++i) {
        if (z && !nonnegative(z[i])) return false;
        for (int c = 0; c < 3; ++c)
            if (!nonnegative(in[i].c[c])) return false;
    }
    return true;
}

static bool valid_weights(const zsss_rgb *w, size_t k)
{
    for (size_t i = 0; i < k; ++i)
        for (int c = 0; c < 3; ++c) {
            double v = w[i].c[c];
            if (!nonnegative(v) || v > 1 || (!i && v == 0)) return false;
        }
    return true;
}

static zsss_rgb pixel(const zsss_rgb *in, const double *z, size_t p,
                      size_t stride, size_t left, size_t right,
                      const zsss_rgb *w, double sigma)
{
    zsss_rgb mean = in[p], total = w[0];
    for (size_t j = 0; j <= left + right; ++j) {
        if (j == left) continue;
        size_t q = p - left * stride + j * stride;
        size_t i = j < left ? left - j : j - left;
        double x = z ? ratio(fabs(z[p] - z[q]), sigma) : 0;
        double gate = exp(-0.5 * x * x);
        for (int c = 0; c < 3; ++c) {
            double v = gate * w[i].c[c];
            total.c[c] += v;
            mean.c[c] = fma(v / total.c[c], in[q].c[c] - mean.c[c], mean.c[c]);
        }
    }
    return mean;
}

static size_t smaller(size_t a, size_t b)
{
    return a < b ? a : b;
}

static bool valid_extent(size_t capacity, size_t width, size_t height, size_t k)
{
    if (!width || !height || !k || height > capacity / width) return false;
    return k <= SIZE_MAX / sizeof(zsss_rgb) && width * height <= SIZE_MAX / sizeof(zsss_rgb);
}

bool zsss_filter(zsss_rgb *out, zsss_rgb *tmp, const zsss_rgb *in,
                 const double *z, size_t capacity, size_t width, size_t height,
                 const zsss_rgb *w, size_t k, double sigma)
{
    if (!out || !tmp || !in || !w || !positive(sigma)) return false;
    if (!valid_extent(capacity, width, height, k)) return false;
    size_t n = width * height;
    if (!valid_planes(out, tmp, in, z, n, w, k) || !valid_weights(w, k)) return false;
    for (size_t p = 0; p < n; ++p) {
        size_t x = p % width;
        tmp[p] = pixel(in, z, p, 1, smaller(x, k - 1), smaller(width - 1 - x, k - 1), w, sigma);
    }
    for (size_t p = 0; p < n; ++p) {
        size_t y = p / width;
        out[p] = pixel(tmp, z, p, width, smaller(y, k - 1), smaller(height - 1 - y, k - 1), w, sigma);
    }
    return true;
}
