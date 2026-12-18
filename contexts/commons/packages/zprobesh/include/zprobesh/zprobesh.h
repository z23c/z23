/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZPROBESH_H
#define ZPROBESH_H

#include <stddef.h>
#include <stdint.h>

typedef struct { double v[3]; } zp_vec;
typedef struct { double c[9][3]; } zp_sh;
typedef struct { double m[3][3]; } zp_matrix;
typedef struct { zp_vec direction, rgb; double solid_angle; } zp_sample;
typedef struct { double mean, variance; } zp_depth;
typedef struct {
    zp_sh irradiance;
    zp_depth face[6]; /* +X, -X, +Y, -Y, +Z, -Z */
} zp_probe;
typedef struct {
    const zp_probe *probes;
    size_t capacity, size[3];
} zp_grid;

bool zp_basis(zp_vec direction, double *out, size_t capacity);
bool zp_project(const zp_sample *samples, size_t count, size_t capacity, zp_sh *out);
bool zp_convolve(const zp_sh *radiance, bool hann, zp_sh *out);
bool zp_rotate(const zp_sh *field, zp_matrix rotation, zp_sh *out);
bool zp_eval(const zp_sh *field, zp_vec normal, zp_vec *out);
bool zp_lookup(const zp_grid *grid, zp_vec point, zp_vec normal, bool visibility, zp_vec *out);
bool zp_digest(const zp_grid *grid, uint64_t *out);

#endif
