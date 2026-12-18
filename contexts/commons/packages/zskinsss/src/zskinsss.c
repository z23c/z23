/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zskinsss/zskinsss.h"

#include <math.h>
#include <stdint.h>

static const double pi = 3.14159265358979323846;

static bool unit(double x)
{
    return x >= 0 && x <= 1;
}

static bool positive(double x)
{
    return x > 0 && isfinite(x);
}

static bool lengths(zskinsss_rgb d)
{
    return positive(d.c[0]) && positive(d.c[1]) && positive(d.c[2]);
}

static double cumulative(double x)
{
    return -0.25 * expm1(-x) - 0.75 * expm1(-x / 3);
}

bool zskinsss_eval(double r, double d, double a, zskinsss_radial *out)
{
    if (!out || !positive(d) || !unit(a) || r < 0 || !isfinite(r)) return false;
    double x = r / d;
    double pdf = (0.25 * (exp(-x) + exp(-x / 3))) / d;
    double profile = r == 0 ? (a == 0 ? 0 : INFINITY) : a * (pdf / (2 * pi)) / r;
    if (!isfinite(pdf) || (r > 0 && !isfinite(profile))) return false;
    *out = (zskinsss_radial){profile, pdf, cumulative(x)};
    return true;
}

/* Solve y^3 + 3y = 4(1-u), y = exp(-x/3). Near zero invert the
   complementary polynomial in t = 1-y to retain small probabilities. */
static double quantile(double u)
{
    if (u > 0.5) return -3 * log(2 * sinh(asinh(2 * (1 - u)) / 3));
    double t = u;
    for (int i = 0; i < 6; ++i)
        t -= (t * (6 + t * (t - 3)) - 4 * u) / (6 + t * (3 * t - 6));
    return -3 * log1p(-t);
}

bool zskinsss_sample(double u, double d, double *radius)
{
    if (!radius || !positive(d) || !unit(u) || u == 1) return false;
    double r = d * quantile(u);
    if (!isfinite(r)) return false;
    *radius = r;
    return true;
}

/* Average max(0, a + b cos(phi)) over a ring of chord length q times radius. */
static double ring(double nl, double q)
{
    double a = nl * (1 - 0.5 * q * q);
    double b = q * sqrt(fmax(0, (1 - nl * nl) * (1 - 0.25 * q * q)));
    if (a >= b) return a;
    if (a <= -b) return 0;
    return (a * acos(-a / b) + sqrt(b * b - a * a)) / pi;
}

bool zskinsss_lookup(double nl, double k, zskinsss_rgb d, zskinsss_rgb *out)
{
    if (!out || !unit(fabs(nl)) || !isfinite(k) || k < 0 || !lengths(d)) return false;
    zskinsss_rgb result = {0};
    for (int c = 0; c < 3; ++c) {
        double scale = k * d.c[c];
        if (!isfinite(scale)) return false;
        if (scale == 0) {
            result.c[c] = fmax(0, nl);
            continue;
        }
        double mass = cumulative(2 / scale);
        for (int i = 0; i < 256; ++i)
            result.c[c] += ring(nl, scale * quantile(mass * ((i + 0.5) / 256))) / 256;
    }
    *out = result;
    return true;
}

/* Project radial probability onto an axis, integrating each pixel bin. */
static double bin(size_t i, double step)
{
    double sum = 0;
    for (int j = 0; j < 64; ++j) {
        double dx = step / cos((j + 0.5) * pi / 128);
        double hi = cumulative((i + 0.5) * dx);
        sum += i == 0 ? hi : 0.5 * (hi - cumulative((i - 0.5) * dx));
    }
    return sum / 64;
}

static bool taps(size_t n)
{
    return (n & 1) && n <= SIZE_MAX / sizeof(zskinsss_rgb);
}

bool zskinsss_kernel(zskinsss_rgb d, double pitch, size_t n,
                     zskinsss_rgb *w, size_t capacity)
{
    if (!w || !lengths(d) || !positive(pitch) || !taps(n) || capacity < n) return false;
    for (int c = 0; c < 3; ++c)
        if (pitch / d.c[c] < 0x1p-1000) return false;
    for (int c = 0; c < 3; ++c) {
        double total = 0;
        for (size_t i = 0; i <= n / 2; ++i) {
            double v = bin(i, pitch / d.c[c]);
            w[n / 2 - i].c[c] = w[n / 2 + i].c[c] = v;
            total += i ? 2 * v : v;
        }
        double sum = 0;
        for (size_t i = 0; i < n; ++i)
            sum += (w[i].c[c] /= total);
        w[n / 2].c[c] += 1 - sum;
    }
    return true;
}

static bool separate(const void *a, size_t na, const void *b, size_t nb)
{
    uintptr_t x = (uintptr_t)a, y = (uintptr_t)b;
    return x <= y ? y - x >= na : x - y >= nb;
}

static bool buffers(const zskinsss_rgb *src, const double *z, size_t pixels,
                    const zskinsss_rgb *w, size_t n, zskinsss_rgb *tmp, zskinsss_rgb *dst)
{
    const void *p[] = {src, z, w, tmp, dst};
    size_t bytes = pixels * sizeof(*src);
    size_t len[] = {bytes, pixels * sizeof(*z), n * sizeof(*w), bytes, bytes};
    for (int i = 0; i < 5; ++i) {
        if (!p[i] || (uintptr_t)p[i] > UINTPTR_MAX - len[i]) return false;
        for (int j = 0; j < i; ++j)
            if (!separate(p[i], len[i], p[j], len[j])) return false;
    }
    return true;
}

static bool colors(const zskinsss_rgb *a, size_t n)
{
    for (size_t i = 0; i < n; ++i)
        for (int c = 0; c < 3; ++c)
            if (!unit(a[i].c[c])) return false;
    return true;
}

static bool normalized(const zskinsss_rgb *w, size_t n)
{
    if (!colors(w, n)) return false;
    for (int c = 0; c < 3; ++c) {
        double sum = 0;
        for (size_t i = 0; i < n; ++i) sum += w[i].c[c];
        if (fabs(sum - 1) > 1e-12) return false;
    }
    return true;
}

static void pass(const zskinsss_rgb *src, const double *z, size_t pixels,
                 size_t span, size_t stride, const zskinsss_rgb *w,
                 size_t n, double guard, zskinsss_rgb *dst)
{
    for (size_t i = 0; i < pixels; ++i) {
        size_t x = i / stride % span;
        zskinsss_rgb v = src[i];
        for (size_t j = 0; j < n; ++j) {
            if (x + j < n / 2 || x + j - n / 2 >= span) continue;
            size_t k = i - x * stride + (x + j - n / 2) * stride;
            if (fabs(z[k] - z[i]) > guard) continue;
            for (int c = 0; c < 3; ++c)
                v.c[c] += w[j].c[c] * (src[k].c[c] - src[i].c[c]);
        }
        dst[i] = v;
    }
}

bool zskinsss_blur(const zskinsss_rgb *src, const double *z, size_t width,
                   size_t height, size_t capacity, const zskinsss_rgb *w,
                   size_t n, double guard, zskinsss_rgb *tmp, zskinsss_rgb *dst)
{
    if (!width || !height || width > SIZE_MAX / sizeof(*src) / height) return false;
    size_t pixels = width * height;
    if (capacity < pixels || !taps(n) || !isfinite(guard) || guard < 0) return false;
    if (!buffers(src, z, pixels, w, n, tmp, dst) || !normalized(w, n) ||
        !colors(src, pixels)) return false;
    for (size_t i = 0; i < pixels; ++i)
        if (!isfinite(z[i])) return false;
    pass(src, z, pixels, width, 1, w, n, guard, tmp);
    pass(tmp, z, pixels, height, width, w, n, guard, dst);
    return true;
}

static double fresnel(double f0, double x)
{
    double t = 1 - x;
    return f0 + (1 - f0) * t * t * t * t * t;
}

static double ggx(double alpha, double nh2, double nv, double nl)
{
    double a2 = alpha * alpha;
    double den = (1 - nh2) + nh2 * a2;
    double v = nv + sqrt(a2 + (1 - a2) * nv * nv);
    double l = nl + sqrt(a2 + (1 - a2) * nl * nl);
    return a2 / (pi * den * den * v * l);
}

/* Minimum V.H over all upper hemisphere lights bounds directional reflection. */
static double transmission(double f0, double x)
{
    double lower = x / sqrt(2 * (1 + sqrt(1 - x * x)));
    return 1 - fresnel(f0, lower);
}

bool zskinsss_shade(zskinsss_surface s, double nv, double nl, double cp,
                    double a, zskinsss_brdf *out)
{
    if (!out || !unit(nv) || !unit(nl) || nv == 0 || nl == 0 || !unit(fabs(cp)))
        return false;
    if (!unit(s.oil) || s.oil < 0.001 || !unit(s.pore) || s.pore < s.oil ||
        !unit(s.oil_weight) || !unit(s.f0) || !unit(a)) return false;
    double v = sqrt(1 - nv * nv), l = sqrt(1 - nl * nl);
    double z = nv + nl;
    double h = hypot(z, hypot(v - l, sqrt(2 * v * l * (1 + cp))));
    double nh = z / h;
    double oil = ggx(s.oil, nh * nh, nv, nl);
    double pore = ggx(s.pore, nh * nh, nv, nl);
    out->specular = fresnel(s.f0, fmin(1, h / 2)) *
                    (s.oil_weight * oil + (1 - s.oil_weight) * pore);
    out->diffuse = a * transmission(s.f0, nv) * transmission(s.f0, nl) / pi;
    return true;
}
