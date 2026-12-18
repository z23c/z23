/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZSSAO_H
#define ZSSAO_H

#include <stddef.h>

typedef struct { double x, y, z; } zssao_vec;

typedef struct {
    size_t width, height, capacity;
    const double *depth;
    const zssao_vec *normal;
} zssao_view;

bool zssao_compute(zssao_view view, double pixel_size, unsigned radius,
                   unsigned slices, double *visibility, zssao_vec *bent,
                   size_t capacity);

double zssao_bounce(double visibility, double albedo);

bool zssao_filter(zssao_view view, const double *input, double *scratch,
                  double *output, size_t capacity, unsigned radius,
                  double spatial_sigma, double depth_sigma, double normal_sigma);

#endif
