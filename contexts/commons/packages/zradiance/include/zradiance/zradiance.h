/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZRADIANCE_H
#define ZRADIANCE_H
#include <stddef.h>

typedef struct { double x, y, z; } zr_vec;
typedef struct { double light, transmission; } zr_ray;
typedef struct { double step, source, opacity; } zr_sample;
typedef zr_sample (*zr_field)(zr_vec position, zr_vec direction, void *context);

typedef struct {
    unsigned dimension, levels, angles, steps;
    size_t nx, ny, nz;
    double spacing, length, background;
    zr_vec origin;
    zr_field field;
    void *context;
} zr_scene;

typedef struct {
    size_t nx, ny, nz, probes, directions, offset;
    double spacing, start, end;
} zr_level;

bool zr_layout(const zr_scene *scene, unsigned level, zr_level *out);
size_t zr_capacity(const zr_scene *scene);
bool zr_trace(const zr_scene *scene, zr_vec origin, zr_vec unit,
              double start, double end, zr_ray *out);
bool zr_solve(const zr_scene *scene, zr_ray *rays, size_t capacity);
bool zr_integrate(const zr_scene *scene, const zr_ray *rays, size_t capacity,
                  unsigned level, size_t probe, zr_vec normal, double *out);
#endif
