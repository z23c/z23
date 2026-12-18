/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZVOXELAO_H
#define ZVOXELAO_H

#include <stddef.h>
#include <stdint.h>

typedef struct { double x, y, z; } zvoxelao_vec;
typedef struct { double ao; zvoxelao_vec bent; } zvoxelao_result;

typedef struct {
    const double *depth;
    size_t width, height, capacity;
    double pitch, radius;
    unsigned slices, steps;
} zvoxelao_view;

/* Signed horizon limits in radians, measured from the view axis. */
double zvoxelao_slice(double left, double right, double tilt);

bool zvoxelao_sample(const zvoxelao_view *view, size_t x, size_t y,
                     zvoxelao_vec normal, zvoxelao_result *out);

zvoxelao_vec gtao_multibounce(double ao, zvoxelao_vec albedo_rgb);
uint64_t zvoxelao_digest(zvoxelao_result sample);

#endif
