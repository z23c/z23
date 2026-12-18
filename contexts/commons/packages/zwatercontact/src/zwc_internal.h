/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZWC_INTERNAL_H
#define ZWC_INTERNAL_H

#include <math.h>
#include <zwatercontact/zwatercontact.h>

typedef struct zcontract_vec3d vec3;
typedef struct zcontract_quatd quat;

static inline vec3 zwc_add(vec3 a, vec3 b)
{
    return (vec3){a.x + b.x, a.y + b.y, a.z + b.z};
}

static inline vec3 zwc_scale(vec3 v, double s)
{
    return (vec3){v.x * s, v.y * s, v.z * s};
}

static inline double zwc_dot(vec3 a, vec3 b)
{
    return a.x*b.x + a.y*b.y + a.z*b.z;
}

static inline vec3 zwc_cross(vec3 a, vec3 b)
{
    return (vec3){a.y*b.z - a.z*b.y, a.z*b.x - a.x*b.z, a.x*b.y - a.y*b.x};
}

static inline vec3 zwc_rotate(quat q, vec3 v)
{
    vec3 axis = {q.x, q.y, q.z};
    vec3 twice = zwc_scale(zwc_cross(axis, v), 2);
    return zwc_add(zwc_add(v, zwc_scale(twice, q.w)), zwc_cross(axis, twice));
}

static inline quat zwc_inverse(quat q)
{
    return (quat){q.w, -q.x, -q.y, -q.z};
}

static inline bool zwc_finite(vec3 v)
{
    return isfinite(v.x) && isfinite(v.y) && isfinite(v.z);
}

static inline double zwc_length(vec3 v)
{
    return hypot(hypot(v.x, v.y), v.z);
}

static inline bool zwc_positive(double x)
{
    return isfinite(x) && x > 0;
}

enum zcontract_err zwc_validate(const zwc_hull *hull, const zwc_water *water,
                                const zwc_body *body, const double *previous,
                                double *scratch, size_t capacity, zwc_result *result);
bool zwc_body_valid(const zwc_body *body);
enum zcontract_err zwc_evaluate(const zwc_hull *hull, const zwc_water *water,
                                const zwc_body *body, const double *previous,
                                double *submerged, double dt, zwc_result *out);

#endif
