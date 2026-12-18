/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
/* Internal libm-free helpers shared by the zhlod translation units.  Only
 * IEEE basic operations, so every compiler computes identical results. */
#ifndef ZHLOD_MATH_H
#define ZHLOD_MATH_H

#include "zhlod/zhlod.h"

#include <float.h>
#include <string.h>

/* Floor(v / cell) without libm; rejects quotients outside int32. */
static inline int zhlod_cell_floor(double v, float cell, int32_t *out)
{
    const double t = v / cell;
    if (!(t >= INT32_MIN && t < 2147483648.0)) return 0;
    const int32_t i = (int32_t)t;
    *out = i - (t < i);
    return 1;
}

/* Deterministic Newton sqrt of a positive finite double (0 otherwise); the
 * seed halves the exponent bits. */
static inline double zhlod_sqrt_wide(double x)
{
    uint64_t bits;
    double y;
    if (!(x > 0.0 && x <= DBL_MAX)) return 0.0;
    memcpy(&bits, &x, sizeof bits);
    bits = (bits >> 1) + UINT64_C(0x1ff8000000000000);
    memcpy(&y, &bits, sizeof y);
    for (int i = 0; i < 6; ++i) y = 0.5 * (y + x / y);
    return y;
}

/* Float sqrt rounded up; 0 when the root does not fit a float. */
static inline float zhlod_sqrt_pos(double x)
{
    if (!(x <= (double)FLT_MAX * FLT_MAX)) return 0.0f;
    float r = (float)zhlod_sqrt_wide(x);
    if ((double)r * r < x) {
        uint32_t u;
        memcpy(&u, &r, sizeof u);
        ++u;
        memcpy(&r, &u, sizeof r);
    }
    return r;
}

/* Squared half-diagonal of an actor box; exact range for any float extents. */
static inline double zhlod_extent2(const zhlod_actor *a)
{
    return (double)a->hx * a->hx + (double)a->hy * a->hy +
           (double)a->hz * a->hz;
}

static inline double zhlod_dist2(const float a[3], const float b[3])
{
    const double dx = (double)a[0] - b[0], dy = (double)a[1] - b[1];
    const double dz = (double)a[2] - b[2];
    return dx * dx + dy * dy + dz * dz;
}

static inline int zhlod_finite(float v)
{
    return v >= -FLT_MAX && v <= FLT_MAX;
}

/* Finite (NaN fails v == v) and within the documented 1e6 coordinate range. */
static inline int zhlod_coord_ok(float v)
{
    return v == v && v <= 1.0e6f && v >= -1.0e6f;
}

static inline int zhlod_actor_ok(const zhlod_actor *a)
{
    if (a->draw_calls == 0u) return 0;
    if (!zhlod_finite(a->hx) || !zhlod_finite(a->hy) || !zhlod_finite(a->hz)) return 0;
    if (a->x + a->hx == a->x - a->hx && a->y + a->hy == a->y - a->hy &&
        a->z + a->hz == a->z - a->hz) return 0;
    if (!(a->hx >= 0.0f) || !(a->hy >= 0.0f) || !(a->hz >= 0.0f)) return 0;
    /* The box radius itself must be a float (rejects hx = hy = FLT_MAX). */
    if (zhlod_extent2(a) > (double)FLT_MAX * FLT_MAX) return 0;
    return zhlod_coord_ok(a->x) && zhlod_coord_ok(a->y) && zhlod_coord_ok(a->z);
}

#endif
