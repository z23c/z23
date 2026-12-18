/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZSMOKE_H
#define ZSMOKE_H
#include <stddef.h>

enum zsmoke_field { ZS_U, ZS_V, ZS_W, ZS_DENSITY, ZS_TEMPERATURE, ZS_FUEL };

typedef struct {
    size_t n[3], capacity;
    double *data;
} zsmoke;

typedef struct {
    double dt, alpha, beta, ambient, confinement;
    double ignition, burn_rate, heat_yield, smoke_yield;
} zsmoke_options;

/* Sizes in doubles. Each dimension must be at least two. */
size_t zsmoke_size(size_t nx, size_t ny, size_t nz);
bool zsmoke_init(zsmoke *g, size_t nx, size_t ny, size_t nz,
                 double *data, size_t capacity);
double *zsmoke_field(zsmoke *g, enum zsmoke_field field);
bool zsmoke_advect(zsmoke *g, double dt, bool corrected);
bool zsmoke_project(zsmoke *g);
bool zsmoke_step(zsmoke *g, zsmoke_options options);
#endif
