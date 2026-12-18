/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "ztaa/ztaa.h"
#include <float.h>
#include <math.h>

typedef struct { double c[3]; } color;
typedef struct { const ztaa_pixel *data; int w, h; } image;
typedef struct {
    color mean, m2;
    double weight;
    ztaa_pixel nearest;
} region;

static double radical(uint64_t n, unsigned base)
{
    double value = 0, step = 1;
    while (n) {
        step /= base;
        value += (n % base) * step;
        n /= base;
    }
    return value - 0.5;
}

ztaa_vec ztaa_jitter(uint32_t frame)
{
    uint64_t n = (uint64_t)frame + 1;
    return (ztaa_vec){(float)radical(n, 2), (float)radical(n, 3)};
}

size_t ztaa_count(ztaa_config p)
{
    unsigned s = p.scale_half;
    if (s < 2 || s > 4 || !p.width || !p.height) return 0;
    if (p.width > 100000000 || p.height > 100000000) return 0;
    if (s == 3 && ((p.width | p.height) & 1)) return 0;
    size_t w = p.width * s / 2, h = p.height * s / 2;
    return w > SIZE_MAX / sizeof(ztaa_pixel) / h ? 0 : w * h;
}

static bool between(double v, double lo, double hi)
{
    return v >= lo && v <= hi;
}

static bool settings(ztaa_config p)
{
    return between(p.jitter.x, -.5, .5) && between(p.jitter.y, -.5, .5)
        && between(p.gamma, 0, FLT_MAX) && between(p.depth_limit, 0, 1)
        && between(p.velocity_limit, 0, FLT_MAX) && between(p.history_weight, 0, 1);
}

static bool valid(const ztaa_pixel *a, size_t n)
{
    for (size_t i = 0; i < n; ++i) {
        if (!between(a[i].depth, 0, 1) || !isfinite(a[i].motion.x)
            || !isfinite(a[i].motion.y)) return false;
        for (int k = 0; k < 3; ++k)
            if (!between(a[i].rgb[k], 0, FLT_MAX)) return false;
    }
    return true;
}

static bool separate(const void *a, size_t n, const void *b, size_t m)
{
    uintptr_t x = (uintptr_t)a, y = (uintptr_t)b;
    return n <= UINTPTR_MAX - x && m <= UINTPTR_MAX - y && (x + n <= y || y + m <= x);
}

static int edge(int x, int width)
{
    return x < 0 ? 0 : x >= width ? width - 1 : x;
}

static ztaa_pixel at(image a, int x, int y)
{
    return a.data[(size_t)edge(y, a.h) * a.w + edge(x, a.w)];
}

static color transform(const float rgb[3])
{
    double r = rgb[0], g = rgb[1], b = rgb[2];
    return (color){{(r + 2*g + b)/4, (r-b)/2, (2*g-r-b)/4}};
}

static color inverse(color v)
{
    double y = v.c[0], co = v.c[1], cg = v.c[2];
    return (color){{y + co - cg, y + cg, y - co - cg}};
}

static void accumulate(region *r, color v)
{
    double w = 1 / (1 + v.c[0]);
    r->weight += w;
    for (int k = 0; k < 3; ++k) {
        double d = v.c[k] - r->mean.c[k];
        r->mean.c[k] += d * (w / r->weight);
        r->m2.c[k] += w * d * (v.c[k] - r->mean.c[k]);
    }
}

static region neighborhood(image a, int x, int y, bool reversed)
{
    region r = {.nearest = at(a, x, y)};
    for (int j = -1; j <= 1; ++j)
        for (int i = -1; i <= 1; ++i) {
            ztaa_pixel q = at(a, x+i, y+j);
            float z = r.nearest.depth;
            if (reversed ? q.depth > z : q.depth < z) r.nearest = q;
            accumulate(&r, transform(q.rgb));
        }
    return r;
}

static bool compatible(ztaa_config p, ztaa_pixel a, ztaa_pixel b)
{
    double x = (double)a.motion.x - b.motion.x, y = (double)a.motion.y - b.motion.y;
    return fabs((double)a.depth - b.depth) <= p.depth_limit
        && x*x + y*y <= (double)p.velocity_limit * p.velocity_limit;
}

typedef struct { double left, middle, right, fraction; } axis;

static axis cubic(double t)
{
    double l = -.5*t*(1-t)*(1-t), r = -.5*t*t*(1-t);
    double m = 1-l-r;
    return (axis){l, m, r, (.5*t + 2*t*t - 1.5*t*t*t)/m};
}

typedef struct {
    image history;
    ztaa_config p;
    ztaa_pixel anchor;
} sampler;

static color tap(sampler s, int x, int y, double u, double v)
{
    color sum = {0};
    for (int j = 0; j <= 1; ++j)
        for (int i = 0; i <= 1; ++i) {
            double w = (i ? u : 1-u) * (j ? v : 1-v);
            if (!w) continue;
            ztaa_pixel q = at(s.history, x+i, y+j);
            if (!compatible(s.p, s.anchor, q)) q = s.anchor;
            for (int k = 0; k < 3; ++k) sum.c[k] += w*q.rgb[k];
        }
    return sum;
}

/* Collapse the inner pair on each axis and omit the four corner products. */
static color resample(sampler s, double x, double y)
{
    int i = (int)x, j = (int)y;
    axis a = cubic(x-i), b = cubic(y-j);
    color mid = tap(s, i, j, a.fraction, b.fraction);
    color left = tap(s, i-1, j, 0, b.fraction);
    color right = tap(s, i+2, j, 0, b.fraction);
    color top = tap(s, i, j-1, a.fraction, 0);
    color bottom = tap(s, i, j+2, a.fraction, 0);
    double norm = a.middle + b.middle - a.middle*b.middle;
    for (int k = 0; k < 3; ++k) {
        double base = mid.c[k];
        double value = (a.middle*b.middle*base
            + b.middle*(a.left*left.c[k] + a.right*right.c[k])
            + a.middle*(b.left*top.c[k] + b.right*bottom.c[k])) / norm;
        /* Roll undershoot smoothly toward zero below half the central estimate. */
        double knee = base * .5;
        if (value < knee) value = knee*knee / (base-value);
        mid.c[k] = value;
    }
    return mid;
}

static color clip(region r, color history, double gamma)
{
    float rgb[3];
    for (int k = 0; k < 3; ++k)
        rgb[k] = (float)(history.c[k] > FLT_MAX ? FLT_MAX : history.c[k]);
    color v = transform(rgb);
    for (int k = 0; k < 3; ++k) {
        double variance = r.m2.c[k] / r.weight;
        double extent = gamma * sqrt(variance > 0 ? variance : 0);
        double lo = r.mean.c[k] - extent, hi = r.mean.c[k] + extent;
        if (v.c[k] < lo) v.c[k] = lo;
        if (v.c[k] > hi) v.c[k] = hi;
    }
    return inverse(v);
}

static ztaa_pixel resolve_pixel(ztaa_config p, image src, image old, int x, int y)
{
    double scale = p.scale_half * .5;
    int i = edge((int)((x+.5)/scale - p.jitter.x), src.w);
    int j = edge((int)((y+.5)/scale - p.jitter.y), src.h);
    ztaa_pixel q = at(src, i, j);
    region r = neighborhood(src, i, j, p.reversed_z);
    double u = x + scale*r.nearest.motion.x, v = y + scale*r.nearest.motion.y;
    double lum = transform(q.rgb).c[0], limit = 8*r.mean.c[0] + 1;
    double gain = lum > limit ? limit/lum : 1;
    for (int k = 0; k < 3; ++k) q.rgb[k] = (float)(gain*q.rgb[k]);
    if (!old.data || !between(u, 0, old.w-1) || !between(v, 0, old.h-1)) return q;
    ztaa_pixel anchor = at(old, (int)(u+.5), (int)(v+.5));
    if (!compatible(p, q, anchor)) return q;
    color h = clip(r, resample((sampler){old, p, anchor}, u, v), p.gamma);
    double l = (h.c[0] + 2*h.c[1] + h.c[2])/4;
    double a = (1.0-p.history_weight)/(1 + gain*lum);
    double b = p.history_weight/(1 + (l > 0 ? l : 0));
    for (int k = 0; k < 3; ++k) {
        double value = (a*q.rgb[k] + b*h.c[k])/(a+b);
        q.rgb[k] = (float)(value < 0 ? 0 : value > FLT_MAX ? FLT_MAX : value);
    }
    return q;
}

static bool buffers(const ztaa_pixel *input, size_t count, const ztaa_pixel *previous,
                    ztaa_pixel *output, size_t n)
{
    size_t bytes = n*sizeof(*output), raw = count*sizeof(*input);
    if (!separate(input, raw, output, bytes)) return false;
    if (previous && (!separate(previous, bytes, output, bytes)
        || !separate(previous, bytes, input, raw) || !valid(previous, n))) return false;
    return valid(input, count);
}

bool ztaa_resolve(ztaa_config p, const ztaa_pixel *input, size_t input_count,
                  const ztaa_pixel *previous, ztaa_pixel *output, size_t history_count)
{
    size_t n = ztaa_count(p), count = p.width*p.height;
    if (!n || !input || !output || input_count < count || history_count < n || !settings(p))
        return false;
    if (!buffers(input, count, previous, output, n)) return false;
    image src = {input, (int)p.width, (int)p.height};
    image old = {previous, src.w*p.scale_half/2, src.h*p.scale_half/2};
    for (int y = 0; y < old.h; ++y)
        for (int x = 0; x < old.w; ++x)
            output[(size_t)y*old.w+x] = resolve_pixel(p, src, old, x, y);
    return true;
}
