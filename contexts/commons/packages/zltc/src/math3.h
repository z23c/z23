/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZLTC_MATH3_H
#define ZLTC_MATH3_H
#include "zltc/zltc.h"
#include <math.h>

typedef zltc_vec vec;
static const double pi = 3.14159265358979323846;

static inline vec mul(vec a, double s)
{
    return (vec){a.x*s, a.y*s, a.z*s};
}

static inline vec add(vec a, vec b)
{
    return (vec){a.x+b.x, a.y+b.y, a.z+b.z};
}

static inline double dot(vec a, vec b)
{
    return a.x*b.x + a.y*b.y + a.z*b.z;
}

static inline vec cross(vec a, vec b)
{
    return (vec){a.y*b.z-a.z*b.y, a.z*b.x-a.x*b.z, a.x*b.y-a.y*b.x};
}

static inline double length(vec a)
{
    return hypot(hypot(a.x, a.y), a.z);
}

static inline bool valid(vec a)
{
    return fabs(a.x)<=1e100 && fabs(a.y)<=1e100 && fabs(a.z)<=1e100;
}

static inline bool structure(const double m[3][3])
{
    return m[2][2] == 1 && m[0][1] == 0 && m[1][0] == 0 &&
           m[1][2] == 0 && m[2][0] == 0 && m[2][1] == 0;
}

static inline bool usable(const zltc_lobe *l, zltc_side side)
{
    if (!l || (side != ZLTC_FRONT && side != ZLTC_BOTH)) return false;
    const double (*m)[3] = l->inverse;
    return l->amplitude > 0 && l->amplitude <= 1 &&
           m[0][0] > 0 && m[0][0] <= 1e12 && fabs(m[0][2]) <= 1e12 &&
           m[1][1] > 0 && m[1][1] <= 1e12 && structure(m);
}

static inline vec transform(const zltc_lobe *l, vec a)
{
    const double (*m)[3] = l->inverse;
    return (vec){m[0][0]*a.x + m[0][2]*a.z, m[1][1]*a.y, a.z};
}

static inline double result(double sum, double amplitude)
{
    return isfinite(sum) ? amplitude*fmin(1, fabs(sum)/(2*pi)) : 0;
}
#endif
