/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZCOIN_INTERNAL_H
#define ZCOIN_INTERNAL_H
#include "zcoinphys/zcoinphys.h"
#include <math.h>
#include <stddef.h>

typedef zcoin_vec Vec;
typedef zcoin_body Body;
typedef zcoin_world World;
typedef zcoin_fixture Fixture;
typedef zcoin_patch Patch;
typedef zcoin_point Point;

#define R ZCOIN_RADIUS
#define H ZCOIN_HALF
#define SKIN 0.000008
#define REST 0.35
static const Vec up = {0, 0, 1};

static inline Vec add(Vec a, Vec b) { return (Vec){a.x + b.x, a.y + b.y, a.z + b.z}; }
static inline Vec sub(Vec a, Vec b) { return (Vec){a.x - b.x, a.y - b.y, a.z - b.z}; }
static inline Vec mul(Vec a, double s) { return (Vec){a.x * s, a.y * s, a.z * s}; }
static inline double dot(Vec a, Vec b) { return a.x * b.x + a.y * b.y + a.z * b.z; }
static inline Vec cross(Vec a, Vec b)
{
    return (Vec){a.y * b.z - a.z * b.y, a.z * b.x - a.x * b.z, a.x * b.y - a.y * b.x};
}
static inline double length(Vec a) { return sqrt(dot(a, a)); }
static inline Vec unit(Vec a) { return mul(a, 1 / length(a)); }
static inline Vec reject(Vec a, Vec n) { return sub(a, mul(n, dot(a, n))); }
static inline Vec orthogonal(Vec n) { return unit(cross(n, fabs(n.z) < .8 ? up : (Vec){0, 1, 0})); }
static inline double clip(double x, double r) { return fmin(r, fmax(-r, x)); }
static inline Vec offset(Vec p, Vec n, double t) { return add(p, mul(n, t)); }
static inline void contact(Patch *m, Vec p, double depth)
{
    if (depth >= -SKIN && m->count < 4) m->point[m->count++] = (Point){.position = p, .depth = depth};
}

Vec coin_support(const Body *a, Vec d);
bool coin_skew(const Body *a, const Body *b, const Fixture *box, Patch *m);
bool coin_detect(World *w, double dt, int target);
void coin_solve(World *w, double dt);
#endif
