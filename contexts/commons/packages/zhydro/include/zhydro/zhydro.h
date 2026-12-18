/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZHYDRO_H
#define ZHYDRO_H

#include <stddef.h>

typedef struct {
    double h, hu, hv, bed;
} zhydro_cell;

typedef struct {
    size_t nx, ny;
    double dx, dy, gravity, manning;
    zhydro_cell *cells, *work;
    size_t capacity, work_capacity;
} zhydro_grid;

/* Returns elapsed time, or zero on rejection. */
double zhydro_step(const zhydro_grid *grid, double max_dt);

/* Move depth from the hull to an adjacent cell with prescribed velocity. */
bool zhydro_wake(const zhydro_grid *grid, size_t hull, size_t crest,
                 double depth, double u, double v);

#endif
