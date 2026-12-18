/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zskylut/zskylut.h"
#include <math.h>
#include <stdint.h>

static const double ground = 6360, top = 6460, pi = 3.141592653589793;
static const double ray[3] = {0.005802, 0.013558, 0.033100};
static const double ozone[3] = {0.000650, 0.001881, 0.000085};
typedef struct { double r, m, o; } density;
typedef struct { double h, mu, sun, angle; } path;
typedef struct { size_t i; double w; } axis;

static bool separate(const void *a, size_t n, const void *b, size_t m)
{
    uintptr_t x = (uintptr_t)a, y = (uintptr_t)b;
    if (!x || !y || n > UINTPTR_MAX - x || m > UINTPTR_MAX - y) return false;
    return x + n <= y || y + m <= x;
}

static bool range(double x, double lo, double hi)
{
    return x >= lo && x <= hi;
}

static density profile(double h)
{
    return (density){exp(-h / 8), exp(-h / 1.2), fmax(0, 1 - fabs(h - 25) / 15)};
}

static double extinction(density d, int c)
{
    return ray[c] * d.r + 0.00444 * d.m + ozone[c] * d.o;
}

static double rho(double h)
{
    return sqrt(h * (2 * ground + h));
}

static double radius(double r, double mu, double s)
{
    return sqrt(r * r + s * (2 * r * mu + s));
}

static double exit_distance(double r, double mu)
{
    double b = r * mu;
    return sqrt(b * b + (top - r) * (top + r)) - b;
}

static double boundary(double h, double mu)
{
    double r = ground + h, b = r * mu;
    if (b < -rho(h)) return -b - sqrt(b * b - h * (2 * ground + h));
    return exit_distance(r, mu);
}

static zsky_color column(double r, double mu, double length)
{
    enum { steps = 512 };
    double ds = length / steps;
    density sum = {0};
    for (int i = 0; i < steps; ++i) {
        density d = profile(radius(r, mu, (i + 0.5) * ds) - ground);
        sum.r += d.r;
        sum.m += d.m;
        sum.o += d.o;
    }
    zsky_color color;
    for (int c = 0; c < 3; ++c) color.rgb[c] = exp(-ds * extinction(sum, c));
    return color;
}

bool zsky_transmittance(zsky_trans *out)
{
    if (!out) return false;
    double H = rho(top - ground);
    for (int y = 0; y < ZSKY_TH; ++y) {
        double p = H * y / (ZSKY_TH - 1);
        double r = sqrt(ground * ground + p * p);
        double near = top - r;
        for (int x = 0; x < ZSKY_TW; ++x) {
            double d = near + (p + H - near) * x / (ZSKY_TW - 1);
            double mu = d > 0 ? (near * (top + r) - d * d) / (2 * r * d) : 1;
            out->t[y][x] = column(r, mu, d);
        }
    }
    return true;
}

static axis coord(double u, size_t n)
{
    double x = fmin(1, fmax(0, u)) * (n - 1);
    size_t i = x >= n - 1 ? n - 2 : (size_t)x;
    return (axis){i, x - i};
}

static zsky_color mix(zsky_color a, zsky_color b, double w)
{
    for (int c = 0; c < 3; ++c) a.rgb[c] += w * (b.rgb[c] - a.rgb[c]);
    return a;
}

static zsky_color sunlight(const zsky_trans *t, double h, double mu)
{
    double p = rho(h), r = ground + h, H = rho(top - ground);
    if (r * mu < -p) return (zsky_color){0};
    double near = top - r;
    axis x = coord((exit_distance(r, mu) - near) / (p + H - near), ZSKY_TW);
    axis y = coord(p / H, ZSKY_TH);
    const zsky_color *a = &t->t[y.i][x.i], *b = &t->t[y.i + 1][x.i];
    return mix(mix(a[0], a[1], x.w), mix(b[0], b[1], x.w), y.w);
}

bool zsky_sample(const zsky_trans *table, double h, double mu, zsky_color *out)
{
    if (!separate(table, sizeof *table, out, sizeof *out) ||
        !range(h, 0, 100) || !range(mu, -1, 1)) return false;
    zsky_color s = sunlight(table, h, mu);
    for (int c = 0; c < 3; ++c)
        if (!range(s.rgb[c], 0, 1)) return false;
    *out = s;
    return true;
}

static zsky_color diffuse(const zsky_multi *m, double h, double sun)
{
    axis x = coord((sun + 1) / 2, ZSKY_MW), y = coord(sqrt(h / 100), ZSKY_MH);
    const zsky_factor *a = &m->ms[y.i][x.i], *b = &m->ms[y.i + 1][x.i];
    return mix(mix(a[0].psi, a[1].psi, x.w), mix(b[0].psi, b[1].psi, x.w), y.w);
}

static double sine(double mu)
{
    return sqrt(fmax(0, 1 - mu * mu));
}

static path direction(double h, double sun, double mu, double phi)
{
    return (path){h, mu, sun, mu * sun + sine(mu) * sine(sun) * cos(phi)};
}

/* Integrate each constant segment exactly. During the angular average
   accumulate the response to unit isotropic incident radiance as well. */
static zsky_pixel march(const zsky_trans *t, const zsky_multi *m,
                        path v, double limit, zsky_color *response)
{
    enum { steps = 96 };
    double g = 0.8, a = v.angle, r = ground + v.h;
    double pr = 3 * (1 + a * a) / (16 * pi);
    double pm = (1 - g * g) / (4 * pi * pow(1 + g * g - 2 * g * a, 1.5));
    double length = fmin(limit, boundary(v.h, v.mu));
    zsky_pixel p = {.trans = {{1, 1, 1}}};
    double start = 0;
    for (int i = 1; i <= steps; ++i) {
        double u = (double)i / steps;
        double end = length * (0.5 - 0.5 * cos(pi * u));
        double s = (start + end) / 2, rs = radius(r, v.mu, s);
        double h = fmax(0, rs - ground), sun = (r * v.sun + s * a) / rs;
        density d = profile(h);
        zsky_color direct = sunlight(t, h, sun);
        zsky_color ambient = m ? diffuse(m, h, sun) : (zsky_color){0};
        for (int c = 0; c < 3; ++c) {
            double br = ray[c] * d.r, bm = 0.003996 * d.m;
            double k = extinction(d, c), loss = -expm1(-k * (end - start));
            double weight = p.trans.rgb[c] * loss / k;
            double source = direct.rgb[c] * (pr * br + pm * bm);
            p.light.rgb[c] += weight * (source + ambient.rgb[c] * (br + bm));
            if (response) response->rgb[c] += weight * (br + bm);
            p.trans.rgb[c] *= 1 - loss;
        }
        start = end;
    }
    return p;
}

static zsky_factor average(const zsky_trans *t, double h, double sun)
{
    enum { rings = 12, sectors = 12, count = rings * sectors };
    zsky_factor f = {0};
    for (int i = 0; i < rings; ++i) {
        double mu = (2.0 * i + 1) / rings - 1;
        for (int j = 0; j < sectors; ++j) {
            path v = direction(h, sun, mu, (2 * j + 1) * pi / sectors);
            zsky_pixel p = march(t, NULL, v, 2 * top, &f.f);
            for (int c = 0; c < 3; ++c) f.psi.rgb[c] += p.light.rgb[c];
        }
    }
    for (int c = 0; c < 3; ++c) {
        f.f.rgb[c] /= count;
        f.psi.rgb[c] /= count * (1 - f.f.rgb[c]);
    }
    return f;
}

static bool valid_trans(const zsky_trans *t)
{
    for (int y = 0; y < ZSKY_TH; ++y)
        for (int x = 0; x < ZSKY_TW; ++x)
            for (int c = 0; c < 3; ++c)
                if (!range(t->t[y][x].rgb[c], 0, 1)) return false;
    return true;
}

bool zsky_scattering(const zsky_trans *table, zsky_multi *out)
{
    if (!separate(table, sizeof *table, out, sizeof *out) || !valid_trans(table))
        return false;
    for (int y = 0; y < ZSKY_MH; ++y) {
        double u = (double)y / (ZSKY_MH - 1);
        for (int x = 0; x < ZSKY_MW; ++x)
            out->ms[y][x] = average(table, 100 * u * u, 2.0 * x / (ZSKY_MW - 1) - 1);
    }
    return true;
}

static bool valid_multi(const zsky_multi *m)
{
    for (int y = 0; y < ZSKY_MH; ++y)
        for (int x = 0; x < ZSKY_MW; ++x)
            for (int c = 0; c < 3; ++c) {
                zsky_factor f = m->ms[y][x];
                if (!range(f.psi.rgb[c], 0, 1) || !(f.f.rgb[c] >= 0 && f.f.rgb[c] < 1))
                    return false;
            }
    return true;
}

static bool fits(zsky_view v, size_t depth, size_t cap)
{
    return v.width > 0 && v.height >= 2 && cap / depth / v.height >= v.width &&
           SIZE_MAX / sizeof(zsky_pixel) / depth / v.height >= v.width;
}

static bool render(const zsky_trans *t, const zsky_multi *m, zsky_view v,
                   double far_km, size_t depth, zsky_pixel *out, size_t cap)
{
    if (!range(v.altitude_km, 0, 100) || !range(v.sun_cos, -1, 1) ||
        !fits(v, depth, cap)) return false;
    size_t bytes = depth * v.width * v.height * sizeof *out;
    if (!separate(t, sizeof *t, m, sizeof *m) ||
        !separate(out, bytes, t, sizeof *t) || !separate(out, bytes, m, sizeof *m) ||
        !valid_trans(t) || !valid_multi(m)) return false;
    for (size_t z = 0; z < depth; ++z) {
        double limit = depth == 1 ? far_km : far_km * ((double)z / (depth - 1));
        for (size_t y = 0; y < v.height; ++y) {
            double mu = sin(pi * ((double)y / (v.height - 1) - 0.5));
            for (size_t x = 0; x < v.width; ++x) {
                path p = direction(v.altitude_km, v.sun_cos, mu, 2 * pi * x / v.width);
                *out++ = march(t, m, p, limit, NULL);
            }
        }
    }
    return true;
}

bool zsky_panorama(const zsky_trans *table, const zsky_multi *multi,
                   zsky_view view, zsky_pixel *out, size_t capacity)
{
    return render(table, multi, view, 2 * top, 1, out, capacity);
}

bool zsky_aerial(const zsky_trans *table, const zsky_multi *multi,
                 zsky_view view, double far_km, size_t depth,
                 zsky_pixel *out, size_t capacity)
{
    if (depth < 2 || !isfinite(far_km) || far_km < 0) return false;
    return render(table, multi, view, far_km, depth, out, capacity);
}
