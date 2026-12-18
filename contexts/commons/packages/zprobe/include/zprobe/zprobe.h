// SPDX-License-Identifier: Apache-2.0
#ifndef ZPROBE_H
#define ZPROBE_H

#include <stddef.h>
#include <stdint.h>

typedef struct { double x, y, z; } zprb_vec;
typedef struct { double u, v; } zprb_uv;
typedef struct { double mean, second; } zprb_moments;
typedef struct {
    zprb_vec direction, radiance;
    double distance;
    bool backface;
} zprb_ray;

typedef struct {
    zprb_vec irradiance[10][10];
    zprb_moments depth[18][18];
    zprb_vec offset;
    bool valid;
} zprb_probe;

typedef struct {
    zprb_probe *probes;
    size_t size[3], ring[3];
    zprb_vec origin;
    double spacing;
} zprb_grid;

bool zprb_oct_encode(zprb_vec direction, zprb_uv *uv);
bool zprb_oct_decode(zprb_uv uv, zprb_vec *direction);
// Start standalone probes zeroed. Alpha is the new frame's contribution.
bool zprb_integrate(zprb_probe *probe, const zprb_ray *rays, size_t count, double alpha);
double zprb_visibility(zprb_moments depth, double distance);
bool zprb_grid_init(zprb_grid *grid, zprb_probe *storage, size_t capacity,
                    size_t nx, size_t ny, size_t nz, zprb_vec origin, double spacing);
size_t zprb_grid_index(const zprb_grid *grid, size_t x, size_t y, size_t z);
bool zprb_grid_scroll(zprb_grid *grid, int dx, int dy, int dz);
// True means the probe moved and needs a fresh ray batch.
bool zprb_relocate(zprb_probe *probe, const zprb_ray *rays, size_t count, double spacing);
// View points toward the eye. Bias distances are in world units.
bool zprb_sample(const zprb_grid *grid, zprb_vec position, zprb_vec normal,
                 zprb_vec view, double normal_bias, double view_bias, zprb_vec *irradiance);
uint64_t zprb_digest(const zprb_grid *grid);

#endif
