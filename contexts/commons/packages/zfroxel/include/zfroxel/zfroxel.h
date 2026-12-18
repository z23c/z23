// SPDX-License-Identifier: Apache-2.0
#ifndef ZFROXEL_H
#define ZFROXEL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct { double x, y, z; } zfrx_vec;
typedef struct { zfrx_vec source; double extinction; } zfrx_cell;
typedef struct { zfrx_vec inscatter; double transmittance; } zfrx_ray;
typedef struct { zfrx_vec rayleigh, extinction; double mie; } zfrx_air;
typedef struct { size_t nx, ny, nz; double near_m, far_m; } zfrx_grid;
typedef struct { zfrx_vec min, max; double extinction; } zfrx_box;
typedef enum { ZFRX_SUN, ZFRX_POINT, ZFRX_SPOT } zfrx_kind;
typedef struct {
    zfrx_kind kind;
    zfrx_vec position, direction, intensity;
    double cone_cos;
} zfrx_light;

typedef double (*zfrx_visibility)(void *context, size_t light, zfrx_vec position);
typedef struct {
    double density, scale_height, albedo, forward_g, backward_g, forward_weight;
    const zfrx_box *boxes;
    size_t box_count;
    const zfrx_light *lights;
    size_t light_count;
    zfrx_visibility visibility;
    void *context;
} zfrx_scene;

typedef struct {
    const zfrx_cell *cells;
    const size_t *indices; // Optional current-to-previous map. SIZE_MAX discards history.
    double weight, clamp;
} zfrx_history;

// Scalar functions return NaN on domain errors. Distances are in metres.
double zfrx_rayleigh(double mu);
double zfrx_hg(double g, double mu);
double zfrx_mie(double forward_g, double backward_g, double weight, double mu);
double zfrx_beer(double extinction, double distance);
bool zfrx_atmosphere(double altitude, zfrx_air *out);
double zfrx_depth(zfrx_grid grid, double slice);
double zfrx_slice(zfrx_grid grid, double depth);

// Dense x-fastest storage. Count must equal nx * ny * nz.
// Discard output on failure. Callbacks must leave all buffers untouched.
bool zfrx_inject(zfrx_grid grid, zfrx_scene scene, zfrx_history history,
                 zfrx_cell *cells, size_t count);
bool zfrx_integrate(zfrx_grid grid, const zfrx_cell *cells, size_t count,
                    size_t x, size_t y, zfrx_ray *out);
bool zfrx_uniform(zfrx_cell medium, double distance, zfrx_ray *out);
bool zfrx_compose(zfrx_ray ray, zfrx_vec surface, zfrx_vec *out);
// Raw binary64 regression fingerprint, including the sign of zero.
bool zfrx_digest(const zfrx_cell *cells, size_t count, uint64_t *out);

#endif
