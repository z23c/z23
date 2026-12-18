/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zmips_internal.h"

#include <math.h>

static double sinc_pi(double x)
{
    double pix;
    if (x == 0.0) return 1.0;
    pix = 3.14159265358979323846 * x;
    return sin(pix) / pix;
}

static double bessel_i0(double x)
{
    double half = x * 0.5;
    double sum = 1.0;
    double term = 1.0;
    int k;
    for (k = 1; k <= 32; k++) {
        term *= half / (double)k;
        term *= half / (double)k;
        sum += term;
        if (term < sum * 1.0e-18) break;
    }
    return sum;
}

static double lanczos3(double x)
{
    double ax = fabs(x);
    if (ax >= 3.0) return 0.0;
    return sinc_pi(x) * sinc_pi(x / 3.0);
}

static double kaiser_sinc(double x, double beta)
{
    double ax = fabs(x);
    double t;
    double win;
    if (ax >= 3.0) return 0.0;
    if (!(beta > 0.0)) beta = 6.0;
    t = ax / 3.0;
    win = bessel_i0(beta * sqrt(1.0 - t * t)) / bessel_i0(beta);
    return sinc_pi(x) * win;
}

int zmips_wrap(int i, int n, int wrap)
{
    int m;
    if (n <= 0) return 0;
    if (wrap == ZMIPS_WRAP_REPEAT) {
        m = i % n;
        if (m < 0) m += n;
        return m;
    }
    if (i < 0) return 0;
    if (i >= n) return n - 1;
    return i;
}

static int ifloor(double x)
{
    int i = (int)x;
    if ((double)i > x) i--;
    return i;
}

static int iceil(double x)
{
    int i = (int)x;
    if ((double)i < x) i++;
    return i;
}

static void span_box(uint32_t dst_i, uint32_t src_n, uint32_t dst_n,
                     struct zmips_span *s)
{
    double start = (double)dst_i * (double)src_n / (double)dst_n;
    double stop = (double)(dst_i + 1u) * (double)src_n / (double)dst_n;
    int hi = (int)stop;
    s->t0 = start;
    s->t1 = stop;
    s->center = 0.0;
    s->scale = 1.0;
    s->lo = (int)start;
    if ((double)hi < stop) hi++;
    if (hi > (int)src_n) hi = (int)src_n;
    if (s->lo < 0) s->lo = 0;
    if (s->lo > hi) s->lo = hi;
    s->hi = hi;
}

static void span_kernel(uint32_t dst_i, uint32_t src_n, uint32_t dst_n,
                        struct zmips_span *s)
{
    double sc = (double)dst_n / (double)src_n;
    double support;
    double c;
    if (sc > 1.0) sc = 1.0;
    if (!(sc > 0.0)) sc = 1.0;
    support = 3.0 / sc;
    c = ((double)dst_i + 0.5) * ((double)src_n / (double)dst_n) - 0.5;
    s->center = c;
    s->scale = sc;
    s->t0 = 0.0;
    s->t1 = 0.0;
    s->lo = ifloor(c - support);
    s->hi = iceil(c + support);
}

void zmips_span(int filter, uint32_t dst_i, uint32_t src_n, uint32_t dst_n,
                struct zmips_span *out)
{
    if (filter == ZMIPS_FILTER_BOX) span_box(dst_i, src_n, dst_n, out);
    else span_kernel(dst_i, src_n, dst_n, out);
}

static double box_overlap(int j, double start, double stop)
{
    double left = (double)j;
    double right = left + 1.0;
    if (left < start) left = start;
    if (right > stop) right = stop;
    if (right <= left) return 0.0;
    return right - left;
}

double zmips_weight(int filter, int j, const struct zmips_span *sp, double beta)
{
    double dist;
    if (filter == ZMIPS_FILTER_BOX) return box_overlap(j, sp->t0, sp->t1);
    dist = ((double)j - sp->center) * sp->scale;
    if (filter == ZMIPS_FILTER_LANCZOS3) return lanczos3(dist);
    return kaiser_sinc(dist, beta);
}
