/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZVOLFOG_H
#define ZVOLFOG_H

#include <stddef.h>

typedef struct { double x, y, z; } zv_vec;
typedef struct {
    size_t nx, ny, nz;
    double near_z, far_z, tan_x, tan_y;
} zv_grid;

typedef struct { double scattering, absorption, source; } zv_medium;
typedef struct { double radiance, transmission; } zv_result;

typedef struct {
    enum { ZV_SPHERE, ZV_BOX } shape;
    zv_vec center, extent;
    zv_medium medium;
} zv_volume;

typedef struct {
    enum { ZV_POINT, ZV_SPOT, ZV_DIRECTIONAL } kind;
    zv_vec position, direction;
    double intensity, cutoff;
} zv_light;

typedef struct {
    zv_medium base;
    double falloff, g;
    const zv_volume *volumes;
    size_t volume_count;
    const zv_light *lights;
    size_t light_count;
} zv_scene;

double zv_depth(zv_grid grid, double k);
double zv_slice(zv_grid grid, double depth);
double zv_phase(double cosine, double g);
bool zv_inject(zv_grid grid, zv_scene scene, zv_medium *cells, size_t capacity);
bool zv_step(zv_medium medium, double dz, zv_result *out);
bool zv_integrate(zv_grid grid, const zv_medium *cells, size_t count,
                  zv_result *out, size_t capacity);
bool zv_sample(zv_grid grid, const zv_result *field, size_t count,
               zv_vec coord, zv_result *out);
bool zv_reproject(zv_grid grid, const zv_result *history, size_t count,
                  zv_vec previous, zv_result current, zv_result low,
                  zv_result high, double weight, zv_result *out);

#endif
