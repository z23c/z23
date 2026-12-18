// SPDX-License-Identifier: Apache-2.0
#ifndef ZSTR_INTERNAL_H
#define ZSTR_INTERNAL_H

#include "zstrand/zstrand.h"
#include <math.h>

typedef zstr_vec vec;
typedef zstr_quat quat;

static inline vec add(vec a, vec b)
{
    return (vec){a.x+b.x, a.y+b.y, a.z+b.z};
}

static inline vec sub(vec a, vec b)
{
    return (vec){a.x-b.x, a.y-b.y, a.z-b.z};
}

static inline vec scale(vec a, double s)
{
    return (vec){a.x*s, a.y*s, a.z*s};
}

static inline double dot(vec a, vec b)
{
    return a.x*b.x + a.y*b.y + a.z*b.z;
}

static inline vec cross(vec a, vec b)
{
    return (vec){a.y*b.z-a.z*b.y, a.z*b.x-a.x*b.z, a.x*b.y-a.y*b.x};
}

static inline quat conjugate(quat a)
{
    return (quat){a.w, scale(a.v,-1)};
}

static inline quat mul(quat a, quat b)
{
    return (quat){a.w*b.w-dot(a.v,b.v),
        add(add(scale(b.v,a.w),scale(a.v,b.w)),cross(a.v,b.v))};
}

static inline quat unit(quat q)
{
    double s = 1/sqrt(q.w*q.w + dot(q.v,q.v));
    return (quat){q.w*s, scale(q.v,s)};
}

static inline quat shortest(quat q)
{
    return q.w < 0 ? (quat){-q.w,scale(q.v,-1)} : q;
}

static inline quat increment(vec rotation)
{
    return unit((quat){1,scale(rotation,0.5)});
}

static inline vec director(quat q)
{
    vec z = {0,0,1};
    return add(z,scale(cross(q.v,add(cross(q.v,z),scale(z,q.w))),2));
}

static inline bool finite_vec(vec v)
{
    return isfinite(v.x) && isfinite(v.y) && isfinite(v.z);
}

bool zstr_valid(const zstr_rod *r, const zstr_scene *s);
void zstr_solve(zstr_rod *r, bool pinned, double h);
void zstr_contacts(zstr_rod *r, const zstr_scene *s, double time, double h);
bool zstr_clear(const zstr_rod *r, const zstr_scene *s);

#endif
