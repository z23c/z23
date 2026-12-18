/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZHEIGHTMAP_H
#define ZHEIGHTMAP_H
#include <stddef.h>

typedef enum { ZH_CATMULL, ZH_CUBIC } zh_mode;
typedef struct {
    size_t width, depth;
    const double *samples, *maxima;
    zh_mode mode;
} zh_grid;

typedef struct {
    double height, dx, dz, xx, xz, zz;
    double nx, ny, nz, slope;
    double gaussian, mean, profile, planform;
} zh_surface;

typedef struct { double x, y, z; } zh_point;
typedef struct { double t; zh_point point; } zh_hit;
typedef enum { ZH_INVALID = -1, ZH_MISS, ZH_HIT } zh_result;

size_t zh_capacity(size_t width, size_t depth);
bool zh_build(zh_grid *grid, size_t width, size_t depth, zh_mode mode,
              const double *samples, size_t count, double *maxima, size_t capacity);
bool zh_eval(const zh_grid *grid, double x, double z, zh_surface *out);
bool zh_ground(const zh_grid *grid, zh_point *point, double max_slope, bool *walkable);
zh_result zh_ray(const zh_grid *grid, zh_point origin, zh_point direction,
                 double limit, zh_hit *hit);
bool zh_horizon(const zh_grid *grid, double azimuth, double *angles, size_t capacity);
double zh_sky_view(const double *angles, size_t count);
bool zh_shadow(double horizon, double elevation);
#endif
