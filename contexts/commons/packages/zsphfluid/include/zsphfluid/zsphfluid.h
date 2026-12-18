/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZSPHFLUID_H
#define ZSPHFLUID_H
#include <stddef.h>
#include <stdint.h>

typedef struct { double x, y, z; } zs_vec;
typedef struct { zs_vec x, v; } zs_particle;
typedef struct {
    size_t head, next;
    int cell[3];
    zs_vec sum, delta;
    double density, alpha;
    double residual, direction;
} zs_work;

typedef struct {
    /* Disjoint caller arrays of n elements each. */
    zs_particle *p;
    zs_work *w;
    size_t n;
    double h, mass, rho0;
    zs_vec box, gravity;
    double xsph, viscosity, cohesion;
} zs_fluid;

double zs_kernel(double r, double h);
zs_vec zs_gradient(zs_vec displacement, double h);
bool zs_build(zs_fluid f);
/* Requires a current grid and n-1 output slots. Returns SIZE_MAX on invalid input. */
size_t zs_neighbors(zs_fluid f, size_t i, size_t *indices, size_t capacity);
/* A failed solve can leave partially updated particles. */
bool zs_project(zs_fluid f);
bool zs_step(zs_fluid f, double seconds);
#endif
