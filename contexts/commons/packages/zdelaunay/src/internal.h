/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zdelaunay/zdelaunay.h"
#include <math.h>
#include <float.h>

static_assert(FLT_RADIX == 2 && DBL_MANT_DIG == 53 && DBL_MAX_EXP == 1024);

static inline bool zd_coord(double x)
{
    return x == 0 || (fabs(x) >= 0x1p-180 && fabs(x) <= 0x1p180);
}

static inline bool zd_valid(zd_point p)
{
    return zd_coord(p.x) && zd_coord(p.y);
}

static inline bool zd_ready(const zd_mesh *m)
{
    return m && m->count >= 3 && m->count <= ZD_MAX && m->faces > 0 && m->faces <= ZD_FACES;
}

static inline bool zd_overlap(const zd_mesh *m, const void *p, size_t bytes)
{
    uintptr_t a = (uintptr_t)m, b = (uintptr_t)p;
    return a <= b ? b - a < sizeof *m : a - b < bytes;
}

zd_area zd_det(zd_point a, zd_point b, zd_point c);
double zd_estimate(const zd_area *a);
zd_area zd_margin(zd_point p, zd_point a, zd_point b);
double zd_intersection(const zd_area *s, const zd_area *t, double u, double v);
