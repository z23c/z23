/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZP_MATH3_H
#define ZP_MATH3_H
#include "zpbrik/zpbrik.h"
#include <math.h>
#include <stddef.h>
#include <stdint.h>
typedef zp_vec V;
typedef zp_quat Q;
#define ID ((Q){1, 0, 0, 0})
#define PI 3.14159265358979323846
static inline bool scalar(double x) { return fabs(x) <= 1e12; }
static inline bool valid(V v) { return scalar(v.x) && scalar(v.y) && scalar(v.z); }
static inline V add(V a, V b) { return (V){a.x + b.x, a.y + b.y, a.z + b.z}; }
static inline V mul(V a, double s) { return (V){a.x * s, a.y * s, a.z * s}; }
static inline V sub(V a, V b) { return add(a, mul(b, -1)); }
static inline double dot(V a, V b) { return a.x * b.x + a.y * b.y + a.z * b.z; }
static inline V cross(V a, V b)
{
    return (V){a.y * b.z - a.z * b.y, a.z * b.x - a.x * b.z, a.x * b.y - a.y * b.x};
}
static inline double len(V a) { return sqrt(dot(a, a)); }
static inline V unit(V a, V fallback)
{
    double d = len(a);
    return d > 1e-14 ? mul(a, 1 / d) : fallback;
}
static inline V xyz(Q a) { return (V){a.x, a.y, a.z}; }
static inline Q quat(double w, V v) { return (Q){w, v.x, v.y, v.z}; }
static inline Q inv(Q q) { return quat(q.w, mul(xyz(q), -1)); }
static inline Q scale(Q q, double s) { return quat(q.w * s, mul(xyz(q), s)); }
static inline double inner(Q a, Q b) { return a.w * b.w + dot(xyz(a), xyz(b)); }
static inline bool rotation(Q q) { return scalar(q.w) && valid(xyz(q)) && inner(q, q) > 1e-24; }
static inline Q norm(Q q)
{
    double d = sqrt(inner(q, q));
    return d > 1e-15 ? scale(q, 1 / d) : ID;
}
static inline Q product(Q a, Q b)
{
    V u = xyz(a), v = xyz(b);
    return norm(quat(a.w * b.w - dot(u, v), add(cross(u, v), add(mul(u, b.w), mul(v, a.w)))));
}
static inline V rotate(Q q, V v)
{
    V t = mul(cross(xyz(q), v), 2);
    return add(v, add(mul(t, q.w), cross(xyz(q), t)));
}
static inline Q turn(V axis, double rad) { return quat(cos(rad / 2), mul(axis, sin(rad / 2))); }
static inline V perpendicular(V a)
{
    V b = fabs(a.x) < 0.8 ? (V){1, 0, 0} : (V){0, 1, 0};
    return unit(cross(a, b), (V){0, 0, 1});
}
static inline Q align_vec(V a, V b)
{
    V c = cross(a, b);
    return turn(unit(c, perpendicular(a)), atan2(len(c), dot(a, b)));
}
static inline Q frame(const zp_rig *r, int i)
{
    int p = r->bone[i].parent;
    return p < 0 ? ID : r->world[p].rotation;
}
static inline bool overlap(const void *a, size_t n, const void *b, size_t m)
{
    uintptr_t x = (uintptr_t)a, y = (uintptr_t)b;
    return x <= y ? y - x < n : x - y < m;
}
bool zp_forward(zp_rig *r);
#endif
