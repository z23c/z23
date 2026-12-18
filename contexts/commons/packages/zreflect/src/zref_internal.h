// SPDX-License-Identifier: Apache-2.0
#ifndef ZREF_INTERNAL_H
#define ZREF_INTERNAL_H
#include <zreflect/zreflect.h>
#include <math.h>

static inline bool zr_overlap(const void *a, size_t n, const void *b, size_t m)
{
    uintptr_t x = (uintptr_t)a, y = (uintptr_t)b;
    return x <= y ? y - x < n : x - y < m;
}

static inline bool zr_unit(double x) { return x >= 0 && x <= 1; }
static inline bool zr_finite(zref_vec v)
{
    return isfinite(v.x) && isfinite(v.y) && isfinite(v.z);
}
static inline double zr_dot(zref_vec a, zref_vec b)
{
    return a.x*b.x + a.y*b.y + a.z*b.z;
}
static inline zref_vec zr_mul(zref_vec a, double s)
{
    return (zref_vec){a.x*s, a.y*s, a.z*s};
}
static inline zref_vec zr_add(zref_vec a, zref_vec b)
{
    return (zref_vec){a.x+b.x, a.y+b.y, a.z+b.z};
}
static inline zref_vec zr_sub(zref_vec a, zref_vec b)
{
    return zr_add(a, zr_mul(b, -1));
}
static inline zref_vec zr_cross(zref_vec a, zref_vec b)
{
    return (zref_vec){a.y*b.z-a.z*b.y, a.z*b.x-a.x*b.z, a.x*b.y-a.y*b.x};
}
static inline zref_vec zr_normal(zref_vec v)
{
    double m = fmax(fabs(v.x),fmax(fabs(v.y),fabs(v.z)));
    v = (zref_vec){v.x/m,v.y/m,v.z/m};
    return zr_mul(v, 1/sqrt(zr_dot(v,v)));
}
static inline double zr_pow5(double x) { return x*x*x*x*x; }

// Base-two radical inverse, shared by both deterministic quadratures.
static inline double zr_angle(unsigned i)
{
    double a = 0, step = 3.14159265358979323846;
    for (; i; i >>= 1, step *= .5)
        if (i & 1u) a += step;
    return a;
}
#endif
