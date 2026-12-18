/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zbluenoise/zbluenoise.h"
#include <math.h>

static bool overlap(const void *p, size_t n, const void *q, size_t m)
{
    uintptr_t a = (uintptr_t)p, b = (uintptr_t)q;
    return a <= b ? b-a < n : a-b < m;
}

static bool valid(const zbn_point *p, size_t n, double *out)
{
    if (!p || !out || !n || n > SIZE_MAX / sizeof *p) return false;
    if (overlap(p, n*sizeof *p, out, sizeof *out)) return false;
    for (size_t i = 0; i < n; ++i)
        if (!(p[i].x >= 0 && p[i].x < 1 && p[i].y >= 0 && p[i].y < 1))
            return false;
    return true;
}

/* Evaluate both open and closed anchored boxes at each coordinate break. */
static double sweep(const zbn_point *p, size_t n, const size_t *order, double x)
{
    size_t open = 0, closed = 0, i = 0;
    double best = 0;
    while (i < n) {
        double y = p[order[i]].y;
        best = fmax(best, x*y - (double)open/n);
        do {
            double u = p[order[i++]].x;
            open += u < x;
            closed += u <= x;
        } while (i < n && p[order[i]].y == y);
        best = fmax(best, (double)closed/n - x*y);
    }
    return fmax(best, x - (double)open/n);
}

bool zbn_star(const zbn_point *p, size_t n, size_t *order, size_t capacity,
              double *out)
{
    if (!order || capacity < n || n > SIZE_MAX / sizeof *order || !valid(p,n,out))
        return false;
    if (overlap(order,n*sizeof *order,p,n*sizeof *p) ||
        overlap(order,n*sizeof *order,out,sizeof *out)) return false;
    for (size_t i = 0; i < n; ++i) {
        size_t j = i;
        while (j && p[order[j-1]].y > p[i].y) {
            order[j] = order[j-1];
            --j;
        }
        order[j] = i;
    }
    double best = sweep(p,n,order,1);
    for (size_t i = 0; i < n; ++i)
        best = fmax(best, sweep(p,n,order,p[i].x));
    *out = best;
    return true;
}

static double axis(double x, double y)
{
    double d = fabs(x-y);
    return fmin(d,1-d);
}

bool zbn_distance(const zbn_point *p, size_t n, double *out)
{
    if (n < 2 || !valid(p,n,out)) return false;
    double best = 1;
    for (size_t i = 1; i < n; ++i)
        for (size_t j = 0; j < i; ++j) {
            double dx = axis(p[i].x,p[j].x), dy = axis(p[i].y,p[j].y);
            best = fmin(best,dx*dx + dy*dy);
        }
    *out = sqrt(best);
    return true;
}

static double mode(const zbn_point *p, size_t n, int x, int y)
{
    double re = 0, im = 0;
    for (size_t i = 0; i < n; ++i) {
        double angle = 0x1.921fb54442d18p+2 * (x*p[i].x + y*p[i].y);
        re += cos(angle);
        im += sin(angle);
    }
    return (re*re + im*im)/n;
}

bool zbn_power(const zbn_point *p, size_t n, unsigned radius, double *out)
{
    if (!radius || radius > 32767 || !valid(p,n,out)) return false;
    int r = (int)radius;
    double total = 0;
    size_t count = 0;
    for (int y = -r; y <= r; ++y)
        for (int x = -r; x <= r; ++x) {
            int d = x*x + y*y;
            if (d < r*r-r+1 || d > r*r+r) continue;
            total += mode(p,n,x,y);
            ++count;
        }
    *out = total/count;
    return true;
}
