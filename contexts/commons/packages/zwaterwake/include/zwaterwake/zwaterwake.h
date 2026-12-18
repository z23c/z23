/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZWATERWAKE_H
#define ZWATERWAKE_H

#include <stddef.h>

/* Row-major cells. Fluxes cross the positive x and y faces. */
typedef struct {
    double depth, eta, qx, qy;
} zw_cell;

typedef struct {
    zw_cell *cells;
    size_t capacity, width, height, sponge;
    double dx, dt, gravity;
} zw_grid;

/* Coordinates in metres from cell (0,0), heading in radians from +x. */
typedef struct {
    double x, y, heading, speed;
} zw_hull;

typedef struct {
    double eta, sx, sy, nx, ny, nz;
    double pitch, roll, drag;
} zw_sample;

bool zw_step(zw_grid grid);
bool zw_stamp(zw_grid grid, zw_hull hull, double volume);
bool zw_measure(zw_grid grid, zw_hull hull, double volume, double density,
                zw_sample *out);
bool zw_kelvin(zw_hull hull, double gravity, double amplitude,
               double x, double y, double *out);

#endif
