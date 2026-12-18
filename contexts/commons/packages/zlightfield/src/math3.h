/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZL_MATH3_H
#define ZL_MATH3_H
#include "zlightfield/zlightfield.h"
#include <math.h>

#define ZL_PI 3.14159265358979323846
static inline zl_vec add(zl_vec a, zl_vec b)
{
    return (zl_vec){a.x+b.x, a.y+b.y, a.z+b.z};
}
static inline zl_vec mul(zl_vec a, double s)
{
    return (zl_vec){a.x*s, a.y*s, a.z*s};
}
static inline zl_vec sub(zl_vec a, zl_vec b)
{
    return add(a, mul(b, -1));
}
static inline double dot(zl_vec a, zl_vec b)
{
    return a.x*b.x + a.y*b.y + a.z*b.z;
}
static inline zl_vec cross(zl_vec a, zl_vec b)
{
    return (zl_vec){a.y*b.z-a.z*b.y, a.z*b.x-a.x*b.z, a.x*b.y-a.y*b.x};
}
static inline bool bounded(zl_vec a)
{
    return fabs(a.x)<=1e30 && fabs(a.y)<=1e30 && fabs(a.z)<=1e30;
}
static inline bool unit(zl_vec *a)
{
    double d = sqrt(dot(*a,*a));
    if (!(d > 1e-100 && d < 1e100)) return false;
    *a = mul(*a, 1/d);
    return true;
}
static inline bool ready(const zl_volume *v)
{
    return v && v->centers && v->atlas && v->minimum && v->count &&
           v->side >= 4 && v->side <= 65536 && v->side%4 == 0 &&
           v->count <= SIZE_MAX / sizeof(zl_texel) / v->side / v->side;
}
static inline size_t wrapped(int x, int y, int n)
{
    if (x < 0 || x >= n) {
        x = x < 0 ? -1-x : 2*n-1-x;
        y = n-1-y;
    }
    if (y < 0 || y >= n) {
        y = y < 0 ? -1-y : 2*n-1-y;
        x = n-1-x;
    }
    return (size_t)y*n+x;
}
#endif
