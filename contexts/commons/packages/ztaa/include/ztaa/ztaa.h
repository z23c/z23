/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZTAA_H
#define ZTAA_H

#include <stddef.h>
#include <stdint.h>

typedef struct { float x, y; } ztaa_vec;
/* Motion points from current to previous in input pixels, excluding jitter. */
typedef struct {
    float rgb[3], depth;
    ztaa_vec motion;
} ztaa_pixel;

typedef struct {
    size_t width, height;
    unsigned scale_half;
    bool reversed_z;
    ztaa_vec jitter;
    float gamma, depth_limit, velocity_limit, history_weight;
} ztaa_config;

/* Add the offset to each input pixel center when sampling the scene. */
ztaa_vec ztaa_jitter(uint32_t frame);
size_t ztaa_count(ztaa_config config);
bool ztaa_resolve(ztaa_config config, const ztaa_pixel *input, size_t input_count,
                  const ztaa_pixel *previous, ztaa_pixel *output, size_t history_count);

#endif
