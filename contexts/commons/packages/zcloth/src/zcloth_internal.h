/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZCLOTH_INTERNAL_H
#define ZCLOTH_INTERNAL_H

#include "zcloth/zcloth.h"

#include <float.h>
#include <math.h>
#include <stddef.h>

typedef struct zcl_vec3 Vec;
typedef struct zcl_cloth Cloth;
typedef struct { double x, y, z; } D3;

static inline D3 wide(Vec v)
{
    return (D3){v.x, v.y, v.z};
}

static inline D3 add(D3 a, D3 b)
{
    return (D3){a.x+b.x, a.y+b.y, a.z+b.z};
}

static inline D3 scale(D3 a, double k)
{
    return (D3){a.x*k, a.y*k, a.z*k};
}

static inline D3 sub(D3 a, D3 b)
{
    return add(a, scale(b, -1));
}

static inline double dot(D3 a, D3 b)
{
    double xy = a.x*b.x + a.y*b.y;
    return xy + a.z*b.z;
}

static inline D3 cross(D3 a, D3 b)
{
    return (D3){a.y*b.z-a.z*b.y, a.z*b.x-a.x*b.z, a.x*b.y-a.y*b.x};
}

static inline double length(D3 a)
{
    return sqrt(dot(a, a));
}

static inline bool representable(D3 v)
{
    return fabs(v.x) <= FLT_MAX && fabs(v.y) <= FLT_MAX && fabs(v.z) <= FLT_MAX;
}

static inline bool finite_vec(Vec v)
{
    return representable(wide(v));
}

static inline bool store(Vec *dst, D3 v)
{
    if (!representable(v))
        return false;
    *dst = (Vec){(float)v.x, (float)v.y, (float)v.z};
    return true;
}

static inline bool nonnegative(float x)
{
    return isfinite(x) && x >= 0;
}

static inline bool fits(uint64_t n, size_t size)
{
    return n <= SIZE_MAX / size;
}

static inline bool buffers(const Cloth *c)
{
    return c && c->pos && c->prev_pos && c->vel && c->inv_mass &&
        c->pos != c->prev_pos && c->pos != c->vel && c->prev_pos != c->vel &&
        c->vert_count && fits(c->vert_count, sizeof(Vec));
}

/* Shared XPBD update for scalar constraints of either arity. */
bool zcl__cloth_project(struct zcl_cloth *c, unsigned n, const uint32_t ids[],
    const D3 grad[], double error, double alpha, double *lambda);

bool zcl__cloth_valid(const struct zcl_cloth *c);
bool zcl__aero_valid(const struct zcl_cloth *c, const struct zcl_aero *aero);
bool zcl__selfcol_valid(const struct zcl_cloth *c, const struct zcl_selfcol *s);
bool zcl__nh_valid(const struct zcl_cloth *c, const struct zcl_nh_tet *tets, uint32_t n);
bool zcl__nh_solve(struct zcl_cloth *c, struct zcl_nh_tet *t, double h2);

/* Unchecked passes: the caller has validated the cloth and the parameters. */
bool zcl__aero_pass(struct zcl_cloth *c, const struct zcl_aero *aero, double h);
bool zcl__selfcol_pass(struct zcl_cloth *c, const struct zcl_selfcol *s, uint32_t *contacts);
void zcl__tear_pass(struct zcl_cloth *c, float threshold, uint8_t *torn_flags,
    struct zcl_tear_report *report);

#endif
