/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZIK_MATH3_H
#define ZIK_MATH3_H
#include "zikchain/zikchain.h"
#include <math.h>
#include <string.h>

#define ZIK_PI 3.14159265358979323846
#define ZIK_OFFSET UINT64_C(14695981039346656037)

static inline bool overlaps(const void *a, size_t n, const void *b, size_t m)
{
    uintptr_t x = (uintptr_t)a, y = (uintptr_t)b;
    return x <= y ? y - x < n : x - y < m;
}

static inline bool valid_array(void *p, size_t n, size_t cap, size_t width,
                               unsigned steps, double tol, zik_result *out)
{
    if (!p || !out || !n || n > cap || cap > SIZE_MAX / width || n > UINT32_MAX)
        return false;
    return steps && steps <= 1000000 && tol >= 0 && tol <= 1e12 &&
           !overlaps(p, cap * width, out, sizeof *out);
}

static inline bool bounded(zik_vec a)
{
    return fabs(a.x) <= 1e12 && fabs(a.y) <= 1e12 && fabs(a.z) <= 1e12;
}

static inline zik_vec add(zik_vec a, zik_vec b)
{
    return (zik_vec){a.x+b.x, a.y+b.y, a.z+b.z};
}

static inline zik_vec sub(zik_vec a, zik_vec b)
{
    return (zik_vec){a.x-b.x, a.y-b.y, a.z-b.z};
}

static inline zik_vec scale(zik_vec a, double k)
{
    return (zik_vec){a.x*k, a.y*k, a.z*k};
}

static inline double dot(zik_vec a, zik_vec b)
{
    return a.x*b.x + a.y*b.y + a.z*b.z;
}

static inline zik_vec cross(zik_vec a, zik_vec b)
{
    return (zik_vec){a.y*b.z-a.z*b.y, a.z*b.x-a.x*b.z, a.x*b.y-a.y*b.x};
}

static inline double norm(zik_vec a)
{
    return sqrt(dot(a,a));
}

static inline zik_vec unit(zik_vec a, zik_vec fallback)
{
    double d = norm(a);
    return d > 0 ? scale(a, 1/d) : fallback;
}

static inline double clamp(double x, double lo, double hi)
{
    return fmax(lo, fmin(hi, x));
}

static inline zik_quat product(zik_quat a, zik_quat b)
{
    zik_vec v = add(add(scale(a.v,b.w),scale(b.v,a.w)), cross(a.v,b.v));
    double w = a.w*b.w-dot(a.v,b.v);
    double r = 1/sqrt(w*w+dot(v,v));
    return (zik_quat){w*r, scale(v,r)};
}

static inline zik_quat inverse(zik_quat a)
{
    return (zik_quat){a.w, scale(a.v,-1)};
}

static inline zik_quat turn(zik_vec axis, double angle)
{
    return (zik_quat){cos(angle/2), scale(axis,sin(angle/2))};
}

static inline zik_vec rotate(zik_quat q, zik_vec a)
{
    zik_vec t = scale(cross(q.v,a),2);
    return add(a,add(scale(t,q.w),cross(q.v,t)));
}

static inline uint64_t mix(uint64_t h, double x)
{
    uint64_t bits;
    static_assert(sizeof bits == sizeof x);
    memcpy(&bits, &x, sizeof bits);
    for (unsigned i = 0; i < 8; ++i) {
        h = (h ^ (bits & 255)) * UINT64_C(1099511628211);
        bits >>= 8;
    }
    return h;
}

static inline uint64_t mix_vec(uint64_t h, zik_vec a)
{
    return mix(mix(mix(h,a.x),a.y),a.z);
}
#endif
