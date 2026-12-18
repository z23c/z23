/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZRG_MATH_H
#define ZRG_MATH_H

/* Private vector helpers and the solver seam between the two sim units. */

#include <math.h>

#include "zragdoll/zragdoll.h"

typedef struct zrg_vec3 V;

static inline V v_add(V a, V b) { return (V){a.x + b.x, a.y + b.y, a.z + b.z}; }
static inline V v_sub(V a, V b) { return (V){a.x - b.x, a.y - b.y, a.z - b.z}; }
static inline V v_mul(V a, double s) { return (V){a.x * s, a.y * s, a.z * s}; }
static inline double v_dot(V a, V b) { return a.x * b.x + a.y * b.y + a.z * b.z; }
/* Euclidean norm. Squares that would overflow or underflow are scaled by the
 * largest magnitude first; ordinary vectors take the direct path. */
static inline double v_len(V a)
{
    double square = v_dot(a, a);
    if (square >= 0x1p-900 && square <= 0x1p900)
        return sqrt(square);
    double big = fmax(fabs(a.x), fmax(fabs(a.y), fabs(a.z)));
    if (!(big > 0) || isinf(big))
        return isnan(square) ? square : big;
    V unit = {a.x / big, a.y / big, a.z / big};
    return big * sqrt(v_dot(unit, unit));
}
static inline bool v_finite(V a)
{
    return isfinite(a.x) && isfinite(a.y) && isfinite(a.z);
}

static inline V v_cross(V a, V b)
{
    return (V){a.y * b.z - a.z * b.y, a.z * b.x - a.x * b.z,
               a.x * b.y - a.y * b.x};
}

/* Unit vector along a, or fallback when a has no usable direction. */
static inline V v_unit(V a, V fallback)
{
    double len = v_len(a);
    return len > 1e-9 ? v_mul(a, 1.0 / len) : fallback;
}

/* a with its component along unit n removed. */
static inline V v_reject(V a, V n) { return v_sub(a, v_mul(n, v_dot(a, n))); }

static inline V v_perpendicular(V n)
{
    V seed = fabs(n.x) < 0.6 ? (V){1, 0, 0} : (V){0, 1, 0};
    return v_unit(v_reject(seed, n), (V){0, 0, 1});
}

/* dir clamped into the cone of half-angle max_angle around unit axis. */
static inline V v_clamp_cone(V dir, V axis, double max_angle)
{
    double cosine = v_dot(dir, axis);
    if (cosine >= cos(max_angle))
        return dir;
    V tangent = v_unit(v_reject(dir, axis), v_perpendicular(axis));
    return v_add(v_mul(axis, cos(max_angle)), v_mul(tangent, sin(max_angle)));
}

/* Turn segment a->b to unit direction dir, keeping length and mass centre. */
static inline void zrg_aim(struct zrg_ragdoll *r, int a, int b, V dir,
                           double fraction)
{
    double wa = r->inv_mass[a], wb = r->inv_mass[b];
    if (wa + wb <= 0)
        return;
    V delta = v_sub(r->pos[b], r->pos[a]);
    V want = v_mul(dir, v_len(delta));
    V fix = v_mul(v_sub(want, delta), fraction / (wa + wb));
    r->pos[a] = v_sub(r->pos[a], v_mul(fix, wa));
    r->pos[b] = v_add(r->pos[b], v_mul(fix, wb));
}

extern const struct zrg_bone zrg_struts[ZRG_STRUT_COUNT];

void zrg_update_axes(struct zrg_ragdoll *r);
void zrg_solve_limits(struct zrg_ragdoll *r);
void zrg_solve_posture(struct zrg_ragdoll *r);
void zrg_damp_posture(struct zrg_ragdoll *r, double h);

#endif
