/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZBRDFMAP_H
#define ZBRDFMAP_H

#include <stddef.h>
#include <stdint.h>

typedef struct { double a, b; } zbrdfmap_dfg;
typedef struct { double x, y, z; } zbrdfmap_vec;
typedef struct { double u, v; } zbrdfmap_point;
typedef struct { const double *data; size_t capacity, side; } zbrdfmap_cube;

zbrdfmap_point zbrdfmap_hammersley(uint32_t i, uint32_t count);
zbrdfmap_point zbrdfmap_sobol(uint32_t i);
bool zbrdfmap_integrate(double nv, double roughness, uint32_t samples, zbrdfmap_dfg *out);
bool zbrdfmap_lut(size_t width, size_t height, uint32_t samples,
                  zbrdfmap_dfg *out, size_t capacity);
double zbrdfmap_compensation(zbrdfmap_dfg d);
double zbrdfmap_ibl(zbrdfmap_dfg d, double f0, double radiance);
uint64_t zbrdfmap_digest(const zbrdfmap_dfg *lut, size_t count);

/* Face order +X -X +Y -Y +Z -Z. Coordinates range from -1 to 1. */
zbrdfmap_vec zbrdfmap_direction(unsigned face, double u, double v);
double zbrdfmap_area(size_t side, size_t x, size_t y);
double zbrdfmap_sample(zbrdfmap_cube cube, zbrdfmap_vec direction);
bool zbrdfmap_filter(zbrdfmap_cube cube, double roughness, size_t side,
                     double *out, size_t capacity);
bool zbrdfmap_mips(zbrdfmap_cube cube, double *out, size_t capacity);
#endif
