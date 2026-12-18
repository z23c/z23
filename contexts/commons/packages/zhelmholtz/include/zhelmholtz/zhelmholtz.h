/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZHELMHOLTZ_H
#define ZHELMHOLTZ_H

#include <stddef.h>
#include <stdint.h>

typedef struct { double x, y, z; } zh_vec;
typedef enum { ZH_PLANE, ZH_SPHERE, ZH_BOX } zh_shape;
typedef struct {
    zh_shape shape;
    zh_vec center, normal_or_halfsize;
    double radius, width;
} zh_wall;
typedef struct { zh_vec potential, velocity; } zh_sample;
typedef struct { size_t nx, ny, nz; } zh_grid;
typedef struct {
    double energy, max_divergence;
    uint64_t digest;
} zh_stats;

/* A null wall selects unbounded noise. */
bool zh_noise(zh_vec point, double wavelength, uint64_t seed,
              const zh_wall *wall, zh_sample *out);

/* Periodic unit cells, x fastest. Each distinct array holds nx*ny*nz entries.
   False on invalid input, arithmetic failure or exhausted sweep budget. */
bool zh_project(zh_grid grid, const zh_vec *field, zh_vec *solenoidal,
                zh_vec *gradient, double *phi, size_t sweeps, double tolerance);
bool zh_measure(zh_grid grid, const zh_vec *field, zh_stats *out);

#endif
