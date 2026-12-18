/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZSSR_H
#define ZSSR_H

#include <stddef.h>

typedef struct { double x, y, z; } zssr_vec;
typedef struct {
    double *data;
    size_t capacity, width, height;
    bool reversed;
} zssr_map;

typedef struct {
    zssr_vec start, end;
    double thickness, alpha, fade_pixels;
    size_t budget;
    bool linear;
} zssr_ray;

typedef struct {
    bool valid, hit;
    size_t steps, pixel;
    zssr_vec point;
    double confidence;
} zssr_result;

typedef struct { bool valid; zssr_vec half, reflected, direction; } zssr_sample;

size_t zssr_size(size_t width, size_t height);
bool zssr_build(zssr_map map, const double *depth, size_t count);
zssr_sample zssr_ggx(zssr_vec view, double alpha, double u, double v);
zssr_result zssr_trace(zssr_map map, zssr_ray ray);
zssr_vec zssr_parallax(zssr_vec position, zssr_vec direction,
                       zssr_vec center, zssr_vec extent);
zssr_vec zssr_blend(zssr_vec screen, zssr_vec environment, double confidence);

#endif
