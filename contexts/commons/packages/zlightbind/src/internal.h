// Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
#ifndef ZLB_INTERNAL_H
#define ZLB_INTERNAL_H

#include "zlightbind/zlightbind.h"

#include <float.h>
#include <math.h>

#define ZLB_PI 3.14159265358979323846f
#define ZLB_LIMIT 1.0e12f
#define ZLB_ZERO ((zlb_vec3){{0, 0, 0}})

static inline bool zlb_between(float x, float lo, float hi)
{
    return x >= lo && x <= hi;
}

static inline bool zlb_vec_between(zlb_vec3 v, float lo, float hi)
{
    return zlb_between(v.v[0], lo, hi) && zlb_between(v.v[1], lo, hi) &&
           zlb_between(v.v[2], lo, hi);
}

static inline bool zlb_vec_valid(zlb_vec3 v)
{
    return zlb_vec_between(v, -ZLB_LIMIT, ZLB_LIMIT);
}

static inline bool zlb_rgb_valid(zlb_rgb v)
{
    return zlb_vec_between(v, 0, ZLB_LIMIT);
}

static inline zlb_vec3 zlb_add(zlb_vec3 a, zlb_vec3 b)
{
    return (zlb_vec3){{a.v[0] + b.v[0], a.v[1] + b.v[1], a.v[2] + b.v[2]}};
}

static inline zlb_vec3 zlb_sub(zlb_vec3 a, zlb_vec3 b)
{
    return (zlb_vec3){{a.v[0] - b.v[0], a.v[1] - b.v[1], a.v[2] - b.v[2]}};
}

static inline zlb_vec3 zlb_scale(zlb_vec3 a, float s)
{
    return (zlb_vec3){{a.v[0] * s, a.v[1] * s, a.v[2] * s}};
}

static inline float zlb_dot(zlb_vec3 a, zlb_vec3 b)
{
    return a.v[0] * b.v[0] + a.v[1] * b.v[1] + a.v[2] * b.v[2];
}

static inline bool zlb_unit(zlb_vec3 *v)
{
    float squared = zlb_dot(*v, *v);
    if (!zlb_between(squared, 1e-24f, FLT_MAX))
        return false;
    *v = zlb_scale(*v, 1 / sqrtf(squared));
    return true;
}

static inline float zlb_clamp(float value, float lo, float hi)
{
    return fminf(fmaxf(value, lo), hi);
}

static inline float zlb_smooth(float value)
{
    float x = zlb_clamp(value, 0, 1);
    return x * x * (3 - 2 * x);
}

static inline bool zlb_span(const void *data, size_t count, size_t limit)
{
    return count <= limit && (count == 0 || data != nullptr);
}

bool zlb_apertures_valid(const zlb_apertures *state);
bool zlb_aperture_sample(const zlb_apertures *state, uint32_t target,
                         zlb_rgb *irradiance, float *weight);
bool zlb_grid_sample(const zlb_world *world, const zlb_surface *surface, zlb_rgb *out);
bool zlb_direct(const zlb_world *world, const zlb_surface *surface, zlb_rgb *out);
bool zlb_ambient(const zlb_world *world, const zlb_surface *surface, zlb_lighting *out);
bool zlb_specular(const zlb_world *world, const zlb_surface *surface, zlb_rgb *out);

#endif
