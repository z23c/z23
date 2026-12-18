/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZFIRE_H
#define ZFIRE_H

#include <stddef.h>

typedef struct {
    double fuel, oxygen, temperature, soot;
    double velocity[3];
} zfire_cell;

typedef struct {
    size_t nx, ny, nz;
    double spacing, ambient, ignition;
    double prefactor, activation, oxygen_ratio, heat, cp, soot_yield;
    double gravity, expansion, confinement, cooling;
} zfire_grid;

typedef struct {
    double red, green, blue;
} zfire_rgb;

zfire_grid zfire_defaults(size_t nx, size_t ny, size_t nz);
bool zfire_step(zfire_grid grid, double dt, const zfire_cell *src, size_t src_count,
                zfire_cell *dst, size_t dst_count);
double zfire_planck(double kelvin, double wavelength_nm);
double zfire_exitance(double kelvin);
double zfire_peak_nm(double kelvin);
bool zfire_emission(double kelvin, double optical_depth, zfire_rgb *out);

#endif
