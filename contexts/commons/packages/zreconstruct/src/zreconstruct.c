// Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
#include "zreconstruct/zreconstruct.h"

#include <float.h>
#include <math.h>

// Form differences, squares and bilateral ratios in wider precision.
static_assert(DBL_MAX_EXP > 2 * (FLT_MAX_EXP - FLT_MIN_EXP + FLT_MANT_DIG + 8));

static double radical_inverse(uint64_t n, unsigned base)
{
    double sum = 0, weight = 1;
    while (n) {
        weight /= base;
        sum += (n % base) * weight;
        n /= base;
    }
    return sum;
}

bool zrec_halton_jitter(uint32_t index, zrec_vec2 *offset)
{
    if (!offset) return false;
    uint64_t n = (uint64_t)index + 1;
    offset->x = (float)(radical_inverse(n, 2) - 0.5);
    offset->y = (float)(radical_inverse(n, 3) - 0.5);
    return true;
}

static bool fail(zrec_output out)
{
    if (out.pixels && out.capacity <= SIZE_MAX / sizeof(zrec_rgb))
        for (size_t i = 0; i < out.capacity; ++i)
            out.pixels[i] = (zrec_rgb){0};
    return false;
}

static bool finite_rgb(zrec_rgb c)
{
    return isfinite(c.r) && isfinite(c.g) && isfinite(c.b);
}

static bool valid_frame(zrec_frame f, zrec_output out)
{
    if (!f.width || !f.height || !f.rgb || !f.depth || !out.pixels) return false;
    if (out.capacity > SIZE_MAX / sizeof(zrec_rgb) ||
        f.width > out.capacity / f.height || f.rgb == out.pixels) return false;
    size_t count = (size_t)f.width * f.height;
    if (count > SIZE_MAX / sizeof(zrec_normal) || count > SIZE_MAX / sizeof(zrec_vec2))
        return false;
    for (size_t i = 0; i < count; ++i)
        if (!finite_rgb(f.rgb[i]) || !isfinite(f.depth[i])) return false;
    return true;
}

static size_t pixel(zrec_frame f, int64_t x, int64_t y)
{
    if (x < 0) x = 0;
    if (y < 0) y = 0;
    if (x >= f.width) x = f.width - 1;
    if (y >= f.height) y = f.height - 1;
    return (size_t)y * f.width + (size_t)x;
}

typedef struct {
    size_t a, b, c, d;
    double u, v;
} footprint;

static double sample(footprint p, double a, double b, double c, double d)
{
    double top = (1 - p.u) * a + p.u * b;
    double bottom = (1 - p.u) * c + p.u * d;
    return (1 - p.v) * top + p.v * bottom;
}

static float bounded(double x)
{
    return (float)fmax(-FLT_MAX, fmin(FLT_MAX, x));
}

typedef struct { double sum, squares, lo, hi; } moments;

static void accumulate(moments *m, double x)
{
    m->sum += x;
    m->squares += x * x;
    m->lo = fmin(m->lo, x);
    m->hi = fmax(m->hi, x);
}

static float resolve(moments m, double history, double current, double alpha)
{
    double mean = m.sum / 9;
    double radius = 2 * sqrt(fmax(0, m.squares / 9 - mean * mean));
    double lo = fmax(m.lo, mean - radius);
    double hi = fmin(m.hi, mean + radius);
    double clipped = fmax(lo, fmin(hi, history));
    return bounded((1 - alpha) * clipped + alpha * current);
}

static zrec_rgb blend(zrec_frame f, size_t i, footprint p,
                      const zrec_rgb *history, double alpha)
{
    zrec_rgb cur = f.rgb[i];
    moments r = {0, 0, cur.r, cur.r}, g = {0, 0, cur.g, cur.g}, b = {0, 0, cur.b, cur.b};
    int64_t x = i % f.width, y = i / f.width;
    for (int dy = -1; dy <= 1; ++dy) {
        for (int dx = -1; dx <= 1; ++dx) {
            zrec_rgb c = f.rgb[pixel(f, x + dx, y + dy)];
            accumulate(&r, c.r);
            accumulate(&g, c.g);
            accumulate(&b, c.b);
        }
    }
    zrec_rgb a0 = history[p.a], a1 = history[p.b], a2 = history[p.c], a3 = history[p.d];
    return (zrec_rgb){
        resolve(r, sample(p, a0.r, a1.r, a2.r, a3.r), cur.r, alpha),
        resolve(g, sample(p, a0.g, a1.g, a2.g, a3.g), cur.g, alpha),
        resolve(b, sample(p, a0.b, a1.b, a2.b, a3.b), cur.b, alpha)
    };
}

static zrec_rgb reproject(zrec_frame f, size_t i, zrec_vec2 mv,
                          const zrec_rgb *history, const float *depth,
                          double alpha, double tol)
{
    double x = i % f.width + (double)mv.x, y = i / f.width + (double)mv.y;
    if (x < 0 || y < 0 || x > f.width - 1 || y > f.height - 1) return f.rgb[i];
    int64_t ix = (int64_t)x, iy = (int64_t)y;
    footprint p = {pixel(f, ix, iy), pixel(f, ix + 1, iy),
                   pixel(f, ix, iy + 1), pixel(f, ix + 1, iy + 1), x - ix, y - iy};
    double prev = sample(p, depth[p.a], depth[p.b], depth[p.c], depth[p.d]);
    if (fabs(prev - f.depth[i]) > tol) return f.rgb[i];
    return blend(f, i, p, history, alpha);
}

static bool valid_history(zrec_rgb c, float depth, zrec_vec2 mv)
{
    return finite_rgb(c) && isfinite(depth) && isfinite(mv.x) && isfinite(mv.y);
}

bool zrec_taa_resolve(zrec_frame f, const zrec_vec2 *motion,
                      const zrec_rgb *history, const float *prev_depth,
                      float alpha, float depth_tol, zrec_output out)
{
    if (!motion || !history || !prev_depth || history == out.pixels ||
        !isfinite(alpha) || alpha < 0 || alpha > 1 ||
        !isfinite(depth_tol) || depth_tol < 0 || !valid_frame(f, out))
        return fail(out);
    size_t count = (size_t)f.width * f.height;
    for (size_t i = 0; i < count; ++i) {
        if (!valid_history(history[i], prev_depth[i], motion[i])) return fail(out);
    }
    for (size_t i = 0; i < count; ++i) {
        out.pixels[i] = reproject(f, i, motion[i], history, prev_depth, alpha, depth_tol);
    }
    return true;
}

typedef struct { double luma, normal, depth; } scales;

static double luma(zrec_rgb c)
{
    return 0.2126 * c.r + 0.7152 * c.g + 0.0722 * c.b;
}

static double dot(zrec_normal a, zrec_normal b)
{
    return (double)a.x * b.x + (double)a.y * b.y + (double)a.z * b.z;
}

static double edge_weight(zrec_frame f, const zrec_normal *n, size_t i, size_t j, scales s)
{
    if (i == j) return 1;
    double dl = (luma(f.rgb[i]) - luma(f.rgb[j])) / s.luma;
    double dz = ((double)f.depth[i] - f.depth[j]) / s.depth;
    double dn = (1 - fmin(1, dot(n[i], n[j]))) / s.normal;
    return exp(-0.5 * (dl * dl + dz * dz + dn * dn));
}

static zrec_rgb filter(zrec_frame f, const zrec_normal *n, size_t i, int step, scales s)
{
    static const int kernel[] = {1, 4, 6, 4, 1};
    double r = 0, g = 0, b = 0, total = 0;
    int64_t x = i % f.width, y = i / f.width;
    for (int dy = -2; dy <= 2; ++dy) {
        for (int dx = -2; dx <= 2; ++dx) {
            size_t j = pixel(f, x + dx * step, y + dy * step);
            double w = kernel[dx + 2] * kernel[dy + 2] * edge_weight(f, n, i, j, s);
            r += w * f.rgb[j].r;
            g += w * f.rgb[j].g;
            b += w * f.rgb[j].b;
            total += w;
        }
    }
    return (zrec_rgb){bounded(r / total), bounded(g / total), bounded(b / total)};
}

static bool positive(float x)
{
    return isfinite(x) && x > 0;
}

bool zrec_atrous_denoise(zrec_frame f, const zrec_normal *normals,
                         unsigned step_size, float sigma_luma,
                         float sigma_normal, float sigma_depth, zrec_output out)
{
    if (!normals || (step_size != 1 && step_size != 2 && step_size != 4) ||
        !positive(sigma_luma) || !positive(sigma_normal) || !positive(sigma_depth) ||
        !valid_frame(f, out)) return fail(out);
    size_t count = (size_t)f.width * f.height;
    for (size_t i = 0; i < count; ++i) {
        zrec_normal n = normals[i];
        if (!isfinite(n.x) || !isfinite(n.y) || !isfinite(n.z)) return fail(out);
        double len2 = dot(normals[i], normals[i]);
        if (fabs(len2 - 1) > 0.001) return fail(out);
    }
    scales s = {sigma_luma, sigma_normal, sigma_depth};
    for (size_t i = 0; i < count; ++i)
        out.pixels[i] = filter(f, normals, i, (int)step_size, s);
    return true;
}
