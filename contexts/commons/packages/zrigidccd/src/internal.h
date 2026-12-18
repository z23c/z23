/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZRIGIDCCD_INTERNAL_H
#define ZRIGIDCCD_INTERNAL_H
#include "zrigidccd/zrigidccd.h"
#include <math.h>
#include <float.h>

typedef zrigidccd_vec Vec;
typedef zrigidccd_body Shape;
typedef zrigidccd_result Result;
typedef struct { Vec a, b, v; } Vertex;
typedef struct { Vertex p[4]; int n; Vertex closest; } Simplex;

static inline Vec add(Vec a, Vec b) { return (Vec){a.x+b.x,a.y+b.y,a.z+b.z}; }
static inline Vec sub(Vec a, Vec b) { return (Vec){a.x-b.x,a.y-b.y,a.z-b.z}; }
static inline Vec mul(Vec a, double t) { return (Vec){a.x*t,a.y*t,a.z*t}; }
static inline double dot(Vec a, Vec b) { return a.x*b.x+a.y*b.y+a.z*b.z; }
static inline Vec cross(Vec a, Vec b)
{
    return (Vec){a.y*b.z-a.z*b.y,a.z*b.x-a.x*b.z,a.x*b.y-a.y*b.x};
}
static inline double norm(Vec a) { return hypot(hypot(a.x,a.y),a.z); }
static inline Vec unit(Vec a)
{
    double n = norm(a);
    if (n > 0 && n < DBL_MIN) {
        /* Recover directional precision before rounding a subnormal length. */
        a = mul(a,1/DBL_EPSILON);
        n = norm(a);
    }
    return n > 0 ? (Vec){a.x/n,a.y/n,a.z/n} : (Vec){1,0,0};
}

typedef zrigidccd_quat Quat;
typedef struct {
    const Shape *shape;
    Vec center, relative;
    Quat q;
    double reach, margin, spin;
} Body;

bool zrigidccd_closest(const Body *a, const Body *b, double eps,
                        Result *r, double *lower);
#endif
