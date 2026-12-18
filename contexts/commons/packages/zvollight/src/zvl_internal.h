/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZVL_INTERNAL_H
#define ZVL_INTERNAL_H

#include "zvollight/zvollight.h"

#include <float.h>
#include <math.h>

typedef struct {
    const zvl_grid *grid;
    zvl_vec3 project_x, project_y, project_z;
    double log_depth_ratio;
    size_t cells, planes;
} zvl_projection;

typedef struct { double rgb[3], a; } zvl_wide_rgba;

static inline double zvl_dot(zvl_vec3 a, zvl_vec3 b)
{
    return a.x * b.x + a.y * b.y + a.z * b.z;
}

static inline zvl_vec3 zvl_sub(zvl_vec3 a, zvl_vec3 b)
{
    return (zvl_vec3){a.x - b.x, a.y - b.y, a.z - b.z};
}

static inline zvl_vec3 zvl_scale(zvl_vec3 v, double s)
{
    return (zvl_vec3){v.x * s, v.y * s, v.z * s};
}

static inline bool zvl_finite_vec(zvl_vec3 v)
{
    return isfinite(v.x) && isfinite(v.y) && isfinite(v.z);
}

static inline bool zvl_position(zvl_vec3 v)
{
    return fabs(v.x) <= FLT_MAX && fabs(v.y) <= FLT_MAX && fabs(v.z) <= FLT_MAX;
}

static inline bool zvl_unit(zvl_vec3 v)
{
    return fabs(zvl_dot(v, v) - 1.0) <= 1e-9;
}

static inline double zvl_clamp(double value, double lo, double hi)
{
    return fmax(lo, fmin(value, hi));
}

static inline double zvl_mix(double a, double b, double t)
{
    return (1.0 - t) * a + t * b;
}

static inline size_t zvl_index(const zvl_grid *g, size_t x, size_t y, size_t z)
{
    return (z * g->ny + y) * g->nx + x;
}

bool zvl_prepare(const zvl_grid *grid, zvl_projection *projection);
double zvl_depth(const zvl_projection *p, double z);
double zvl_slice(const zvl_projection *p, double depth);
zvl_vec3 zvl_unproject(const zvl_projection *p, zvl_vec3 froxel);
bool zvl_project(const zvl_projection *p, zvl_vec3 world, zvl_vec3 *froxel);
zvl_vec3 zvl_jitter(uint32_t frame);
void zvl_material(const zvl_scene *scene, zvl_vec3 world, zvl_wide_rgba *medium);

bool zvl_light_valid(zvl_light light);
bool zvl_lighting(const zvl_scene *scene, const zvl_grid *grid, zvl_vec3 world,
                  zvl_wide_rgba medium, zvl_rgba *cell);

bool zvl_pack(zvl_wide_rgba v, zvl_rgba *out);
bool zvl_rgba_valid(zvl_rgba v, float max_alpha);
bool zvl_trilinear(const zvl_grid *g, size_t depth, const zvl_rgba *cells,
                   zvl_vec3 index, float max_alpha, zvl_rgba *out);
bool zvl_reproject(const zvl_projection *current, const zvl_projection *previous,
                   const zvl_rgba *raw, const zvl_rgba *history, float alpha,
                   zvl_rgba *filtered);
bool zvl_integrate(const zvl_projection *p, const zvl_rgba *cells,
                   zvl_rgba *integrated);

#endif
