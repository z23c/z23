/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zmotionblur/zmotionblur.h"
#include <math.h>
#include <stdint.h>

static size_t tiles(size_t n, size_t k)
{
    return 1 + (n - 1) / k;
}

static bool valid(zmb_settings s)
{
    return s.width && s.height && s.tile && s.tile <= 65535 &&
           s.pairs && s.pairs <= 4096 && s.radius >= 0 && s.radius <= s.tile &&
           s.shutter >= 0 && s.shutter <= 360 &&
           isfinite(s.depth_range) && s.depth_range > 0;
}

size_t zmb_workspace(zmb_settings s)
{
    if (!valid(s) || s.width > SIZE_MAX / sizeof(zmb_pixel) / s.height)
        return 0;
    size_t n = s.width * s.height;
    size_t m = tiles(s.width, s.tile) * tiles(s.height, s.tile);
    if (m > (SIZE_MAX / sizeof(zmb_vec) - n) / 2) return 0;
    return n + 2 * m;
}

static bool disjoint(const void *a, size_t na, const void *b, size_t nb)
{
    uintptr_t x = (uintptr_t)a, y = (uintptr_t)b;
    if (na > UINTPTR_MAX - x || nb > UINTPTR_MAX - y) return false;
    return x < y ? y - x >= na : x - y >= nb;
}

static bool finite_pixel(zmb_pixel p)
{
    return isfinite(p.color.r) && isfinite(p.color.g) && isfinite(p.color.b) &&
           isfinite(p.depth) && p.depth > 0 &&
           isfinite(p.camera.x) && isfinite(p.camera.y) &&
           isfinite(p.object.x) && isfinite(p.object.y);
}

static double larger(double a, double b)
{
    return a > b ? a : b;
}

static double smooth(double x)
{
    if (x <= 0) return 0;
    if (x >= 1) return 1;
    return x * x * (3 - 2 * x);
}

static double square(zmb_vec v)
{
    return v.x * v.x + v.y * v.y;
}

/* Scale first so the square root iteration has an argument in [1,2]. */
static double length(zmb_vec v)
{
    double m = larger(fabs(v.x), fabs(v.y));
    if (!m) return 0;
    double a = square((zmb_vec){v.x / m, v.y / m});
    double r = 1;
    for (int i = 0; i < 6; ++i) r = (r + a / r) * 0.5;
    return m * r;
}

static zmb_vec velocity(zmb_settings s, zmb_pixel p)
{
    double t = s.shutter / 720;
    zmb_vec v = {t * p.camera.x + t * p.object.x,
                 t * p.camera.y + t * p.object.y};
    double m = larger(fabs(v.x), fabs(v.y));
    if (!m || !s.radius) return (zmb_vec){0};
    zmb_vec unit = {v.x / m, v.y / m};
    double norm = length(unit);
    double r = m >= s.radius / norm ? s.radius : m * norm;
    if (r <= 0.5) return (zmb_vec){0};
    double scale = r * smooth(2 * r - 1) / norm;
    return (zmb_vec){unit.x * scale, unit.y * scale};
}

static void peak(zmb_vec *best, zmb_vec candidate)
{
    if (square(candidate) > square(*best)) *best = candidate;
}

static void reduce(zmb_settings s, const zmb_pixel *in, zmb_vec *v, zmb_vec *tile)
{
    size_t cols = tiles(s.width, s.tile);
    size_t count = cols * tiles(s.height, s.tile);
    for (size_t i = 0; i < count; ++i) tile[i] = (zmb_vec){0};
    for (size_t y = 0; y < s.height; ++y) {
        for (size_t x = 0; x < s.width; ++x) {
            size_t i = y * s.width + x;
            v[i] = velocity(s, in[i]);
            peak(&tile[y / s.tile * cols + x / s.tile], v[i]);
        }
    }
}

static void dilate(zmb_settings s, const zmb_vec *tile, zmb_vec *near)
{
    size_t cols = tiles(s.width, s.tile), rows = tiles(s.height, s.tile);
    for (size_t y = 0; y < rows; ++y) {
        for (size_t x = 0; x < cols; ++x) {
            zmb_vec best = {0};
            for (size_t j = y ? y - 1 : 0; j <= y + 1 && j < rows; ++j)
                for (size_t i = x ? x - 1 : 0; i <= x + 1 && i < cols; ++i)
                    peak(&best, tile[j * cols + i]);
            near[y * cols + x] = best;
        }
    }
}

typedef struct { double cone, cylinder; } footprint;

static footprint coverage(zmb_vec v, zmb_vec d, double distance)
{
    double r = length(v);
    if (!r) return (footprint){0};
    double side = fabs(d.x * v.y - d.y * v.x) / r;
    double line = smooth(1 - side);
    return (footprint){line * larger(0, 1 - distance / r),
                       line * smooth(r + 0.5 - distance)};
}

static double weight(double dz, double range, footprint center, footprint tap)
{
    if (dz > range) dz = range;
    if (dz < -range) dz = -range;
    double scatter = smooth(1 - dz / range);
    double gather = smooth(1 + dz / range);
    return scatter * tap.cone + gather * center.cone +
           2 * center.cylinder * tap.cylinder;
}

static size_t offset(size_t x, double delta, size_t limit)
{
    size_t step = (size_t)(fabs(delta) + 0.5);
    if (delta < 0) return step > x ? 0 : x - step;
    return step >= limit - x ? limit - 1 : x + step;
}

static double mix(double a, double b, double t)
{
    if ((a < 0) != (b < 0)) return a * (1 - t) + b * t;
    return a + (b - a) * t;
}

typedef struct {
    zmb_settings s;
    const zmb_pixel *in;
    const zmb_vec *v;
    size_t x, y;
} sample_point;

static void integrate(sample_point p, zmb_vec delta, zmb_rgb *color, double *sum)
{
    size_t x = offset(p.x, delta.x, p.s.width);
    size_t y = offset(p.y, delta.y, p.s.height);
    size_t i = p.y * p.s.width + p.x, j = y * p.s.width + x;
    if (i == j) return;
    zmb_vec d = {(double)x - (double)p.x, (double)y - (double)p.y};
    double distance = length(d);
    double w = weight(p.in[j].depth - p.in[i].depth, p.s.depth_range,
                      coverage(p.v[i], d, distance), coverage(p.v[j], d, distance));
    if (!w) return;
    *sum += w;
    double t = w / *sum;
    zmb_rgb b = p.in[j].color;
    color->r = mix(color->r, b.r, t);
    color->g = mix(color->g, b.g, t);
    color->b = mix(color->b, b.b, t);
}

static void sweep(sample_point p, zmb_vec axis, zmb_rgb *color, double *sum)
{
    for (size_t k = 0; k < p.s.pairs; ++k) {
        double t = (k + 0.5) / p.s.pairs;
        zmb_vec d = {axis.x * t, axis.y * t};
        integrate(p, d, color, sum);
        integrate(p, (zmb_vec){-d.x, -d.y}, color, sum);
    }
}

static zmb_rgb reconstruct(sample_point p, zmb_vec axis)
{
    size_t i = p.y * p.s.width + p.x;
    zmb_rgb color = p.in[i].color;
    double radius = length(axis);
    if (radius <= 0.5) return color;
    zmb_vec local = p.v[i];
    double sum = p.s.pairs / larger(1, length(local));
    sweep(p, axis, &color, &sum);
    if (fabs(axis.x * local.y - axis.y * local.x) > 0.5 * radius)
        sweep(p, local, &color, &sum);
    return color;
}

bool zmb_render(zmb_settings s, const zmb_pixel *in, size_t pixels,
                zmb_vec *work, size_t vectors, zmb_rgb *out, size_t colors)
{
    size_t count = zmb_workspace(s);
    if (!count || !in || !work || !out) return false;
    size_t n = s.width * s.height;
    if (pixels < n || vectors < count || colors < n) return false;
    size_t a = n * sizeof(*in), b = count * sizeof(*work), c = n * sizeof(*out);
    if (!disjoint(in, a, work, b) || !disjoint(in, a, out, c) ||
        !disjoint(work, b, out, c)) return false;
    for (size_t i = 0; i < n; ++i)
        if (!finite_pixel(in[i])) return false;

    size_t cols = tiles(s.width, s.tile);
    zmb_vec *tile = work + n, *near = tile + cols * tiles(s.height, s.tile);
    reduce(s, in, work, tile);
    dilate(s, tile, near);
    for (size_t y = 0; y < s.height; ++y) {
        for (size_t x = 0; x < s.width; ++x) {
            sample_point p = {s, in, work, x, y};
            out[y * s.width + x] = reconstruct(p, near[y / s.tile * cols + x / s.tile]);
        }
    }
    return true;
}
