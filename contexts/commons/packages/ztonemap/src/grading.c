/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "ztonemap/ztonemap.h"
#include <float.h>
#include <math.h>
#include <stdint.h>

static bool valid(ztm_rgb v, double limit)
{
    return fabs(v.r) <= limit && fabs(v.g) <= limit && fabs(v.b) <= limit;
}

typedef struct { double fraction; size_t stride; } axis;

static void descending(axis *a, axis *b)
{
    if (a->fraction < b->fraction) {
        axis tmp = *a;
        *a = *b;
        *b = tmp;
    }
}

static bool cube(size_t n, size_t count)
{
    return n >= 2 && n <= SIZE_MAX/n && n*n <= SIZE_MAX/n
        && n*n*n == count && count <= SIZE_MAX/sizeof(ztm_rgb);
}

bool ztm_lut(const ztm_rgb *grid, size_t count, size_t edge, ztm_rgb x, ztm_rgb *out)
{
    if (!grid || !out || !cube(edge, count) || !valid(x, DBL_MAX)) return false;
    double input[] = {x.r, x.g, x.b};
    axis a[3];
    size_t index = 0, stride = 1;
    for (int i = 0; i < 3; ++i) {
        double u = fmin(1, fmax(0, input[i]))*(edge-1);
        size_t base = (size_t)u;
        if (base == edge-1) --base;
        index += base*stride;
        a[i] = (axis){u-base, stride};
        stride *= edge;
    }
    descending(&a[0], &a[1]);
    descending(&a[1], &a[2]);
    descending(&a[0], &a[1]);
    double w[] = {1-a[0].fraction, a[0].fraction-a[1].fraction,
                  a[1].fraction-a[2].fraction, a[2].fraction};
    ztm_rgb y = {0};
    for (int i = 0; i < 4; ++i) {
        ztm_rgb v = grid[index];
        if (!valid(v, DBL_MAX/4)) return false;
        y.r += w[i]*v.r;
        y.g += w[i]*v.g;
        y.b += w[i]*v.b;
        if (i < 3) index += a[i].stride;
    }
    *out = y;
    return true;
}

bool ztm_meter(const ztm_rgb *pixels, size_t count, ztm_histogram *out)
{
    if (!pixels || !out || !count || count > SIZE_MAX/sizeof(*pixels)) return false;
    ztm_histogram h = {0};
    for (size_t i = 0; i < count; ++i) {
        ztm_rgb p = pixels[i];
        if (!valid(p, DBL_MAX) || p.r < 0 || p.g < 0 || p.b < 0) return false;
        double y = 0.2126*fmin(p.r, 0x1p36) + 0.7152*fmin(p.g, 0x1p36)
                 + 0.0722*fmin(p.b, 0x1p36);
        double bin = floor(log2(fmax(y, 0x1p-32)))+32;
        ++h.bins[(size_t)fmin(63, bin)];
    }
    *out = h;
    return true;
}

bool ztm_target(const ztm_histogram *h, double low, double high, double *gain)
{
    if (!h || !gain || !(0 <= low && low < high && high <= 1)) return false;
    size_t total = 0;
    for (int i = 0; i < 64; ++i) {
        if (h->bins[i] > SIZE_MAX-total) return false;
        total += h->bins[i];
    }
    double start = low*total, end = high*total;
    if (start >= end) return false;
    size_t pos = 0;
    double sum = 0;
    for (int i = 0; i < 64; ++i) {
        double left = fmax(start, pos);
        pos += h->bins[i];
        double kept = fmax(0, fmin(end, pos)-left);
        sum += kept*(i-31.5);
    }
    *gain = 0.18*exp2(-sum/(end-start));
    return true;
}

double ztm_adapt(double gain, double target, double seconds)
{
    if (!(gain > 0 && target > 0 && seconds >= 0)
        || !isfinite(gain) || !isfinite(target) || !isfinite(seconds)) return 0;
    double rate = target < gain ? 4 : 1;
    double alpha = -expm1(-rate*fmin(seconds, 100));
    if (alpha == 1) return target;
    double next = gain + (target-gain)*alpha;
    return fmin(fmax(gain, target), fmax(fmin(gain, target), next));
}
