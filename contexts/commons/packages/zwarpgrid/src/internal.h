/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZW_INTERNAL_H
#define ZW_INTERNAL_H
#include "zwarpgrid/zwarpgrid.h"
#include <stdint.h>
#include <math.h>

static inline bool overlap(const void *a, size_t n, const void *b, size_t m)
{
    uintptr_t x = (uintptr_t)a, y = (uintptr_t)b;
    return x <= y ? y - x < n : x - y < m;
}

static inline bool valid(zw_point p, int d)
{
    return isfinite(p.v[0]) && isfinite(p.v[1]) && isfinite(p.v[2])
        && (d == 3 || p.v[2] == 0);
}

static inline zw_point add(zw_point a, double k, zw_point b)
{
    for (int i = 0; i < 3; ++i) a.v[i] += k * b.v[i];
    return a;
}

static inline zw_point scale(zw_point a, double k)
{
    for (int i = 0; i < 3; ++i) a.v[i] *= k;
    return a;
}

static inline double dot(zw_point a, zw_point b)
{
    return a.v[0]*b.v[0] + a.v[1]*b.v[1] + a.v[2]*b.v[2];
}

static inline zw_point cross(zw_point a, zw_point b)
{
    zw_point c;
    for (int i = 0; i < 3; ++i) {
        int j = (i+1)%3, k = (i+2)%3;
        c.v[i] = a.v[j]*b.v[k] - a.v[k]*b.v[j];
    }
    return c;
}

void zw_outer(zw_matrix *m, zw_point a, zw_point b, double w);
zw_point zw_apply(zw_matrix m, zw_point p);
zw_matrix zw_polar(zw_matrix m, int d);
double zw_local(zw_mesh *m);
#endif
