/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZFLIP_H
#define ZFLIP_H

#include <stddef.h>

typedef enum { ZFLIP_BLEND, ZFLIP_APIC } zflip_mode;
typedef enum { ZFLIP_LINEAR, ZFLIP_QUADRATIC } zflip_kernel;
typedef enum { ZFLIP_PCG, ZFLIP_RBGS } zflip_solver;

typedef struct {
    double x[3], v[3], C[3][3], mass;
} zflip_particle;

typedef struct {
    size_t nx, ny, nz; /* nz = 1 selects two dimensions */
    zflip_mode mode;
    zflip_kernel kernel;
    zflip_solver solver;
    double alpha, gravity[3], confinement;
    unsigned iterations;
} zflip_config;

typedef struct {
    bool ok;
    double max_div;
    size_t stride[3], count;
    double *velocity[3], *pressure, *fluid;
} zflip_result;

/* Arena length in doubles. Zero indicates an invalid configuration. */
size_t zflip_size(zflip_config config);

/* dt = 0 performs only the two transfers. */
zflip_result zflip_step(zflip_config config, zflip_particle *particles, size_t n,
                        double dt, double *arena, size_t length);

#endif
