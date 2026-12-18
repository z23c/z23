/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: private helpers shared by the zaudio translation units. */

#ifndef ZAUDIO_INTERNAL_H
#define ZAUDIO_INTERNAL_H

#include "zaudio/zaudio.h"

#include <math.h>
#include <stdbool.h>
#include <stdint.h>

typedef struct {
    double x, y, z;
} zaud_d3;

typedef struct {
    zaud_d3 forward, right, up;
} zaud_basis;

static inline bool valid_rate(uint32_t sample_rate_hz)
{
    return sample_rate_hz >= 8000u && sample_rate_hz <= 192000u;
}

static inline bool zaud_finite3(zaud_vec3 v)
{
    return isfinite(v.x) && isfinite(v.y) && isfinite(v.z);
}

/* to - from, widened so extreme float coordinates stay finite. */
static inline zaud_d3 zaud_delta(zaud_vec3 from, zaud_vec3 to)
{
    return (zaud_d3){(double)to.x - from.x, (double)to.y - from.y,
                     (double)to.z - from.z};
}

static inline double zaud_dot(zaud_d3 a, zaud_d3 b)
{
    return a.x * b.x + a.y * b.y + a.z * b.z;
}

/* Float-range components square well inside double range. */
static inline double zaud_length(zaud_d3 v)
{
    return sqrt(zaud_dot(v, v));
}

static inline bool zaud_unit(zaud_d3 *v)
{
    double length = zaud_length(*v);
    if (!(length > 1.0e-6))
        return false;
    *v = (zaud_d3){v->x / length, v->y / length, v->z / length};
    return true;
}

/* Orthonormal listener frame; false if the pose is unusable. */
static inline bool zaud_listener_basis(const zaud_listener *l, zaud_basis *b)
{
    if (!l || !zaud_finite3(l->position) || !zaud_finite3(l->velocity) ||
        !zaud_finite3(l->forward) || !zaud_finite3(l->up))
        return false;
    zaud_d3 f = {l->forward.x, l->forward.y, l->forward.z};
    zaud_d3 u = {l->up.x, l->up.y, l->up.z};
    if (!zaud_unit(&f) || !zaud_unit(&u))
        return false;
    zaud_d3 r = {f.y * u.z - f.z * u.y, f.z * u.x - f.x * u.z,
                 f.x * u.y - f.y * u.x};
    if (!zaud_unit(&r))
        return false;
    b->forward = f;
    b->right = r;
    b->up = (zaud_d3){r.y * f.z - r.z * f.y, r.z * f.x - r.x * f.z,
                      r.x * f.y - r.y * f.x};
    return true;
}

#endif
