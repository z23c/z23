/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZGJK_INTERNAL_H
#define ZGJK_INTERNAL_H
#include "zgjk/zgjk.h"
#include <math.h>
#include <float.h>

typedef zgjk_vec Vec;
typedef zgjk_shape Shape;
typedef zgjk_result Result;
typedef struct { Vec a, b, v; } Vertex;
typedef struct { Vertex p[4]; int n; Vertex closest; } Simplex;
typedef struct { const Shape *a, *b; double eps; } Pair;

static inline Vec add(Vec a, Vec b) { return (Vec){a.x+b.x,a.y+b.y,a.z+b.z}; }
static inline Vec sub(Vec a, Vec b) { return (Vec){a.x-b.x,a.y-b.y,a.z-b.z}; }
static inline Vec mul(Vec a, double t) { return (Vec){a.x*t,a.y*t,a.z*t}; }
static inline double dot(Vec a, Vec b) { return a.x*b.x+a.y*b.y+a.z*b.z; }
static inline Vec cross(Vec a, Vec b)
{
    return (Vec){a.y*b.z-a.z*b.y,a.z*b.x-a.x*b.z,a.x*b.y-a.y*b.x};
}
static inline double norm(Vec a) { return sqrt(dot(a,a)); }
static inline Vec unit(Vec a)
{
    double n = norm(a);
    return n > 0 ? mul(a,1/n) : (Vec){1,0,0};
}

bool zgjk_valid(const Shape *s, const void *out, size_t bytes);
bool zgjk_bounded(Vec a);
Vertex zgjk_extreme(Pair pair, Vec d);
double zgjk_margin(const Shape *s);
bool zgjk_section(Pair pair, Result *r);
Vec zgjk_rotate(zgjk_quat q, Vec v, double sign);
Vec zgjk_axis(const Shape *s);
zgjk_status zgjk_solve(const Shape *a, const Shape *b, Result *out);
void zgjk_reduce(Simplex *s);
zgjk_status zgjk_epa(Pair pair, Simplex s, Result *r);
#endif
