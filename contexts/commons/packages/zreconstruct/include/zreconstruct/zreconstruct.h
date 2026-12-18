// Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
#ifndef ZRECONSTRUCT_H
#define ZRECONSTRUCT_H

#include <stddef.h>
#include <stdint.h>

typedef struct { float r, g, b; } zrec_rgb;
typedef struct { float x, y; } zrec_vec2;
typedef struct { float x, y, z; } zrec_normal;

typedef struct {
    uint32_t width, height;
    const zrec_rgb *rgb;
    const float *depth;
} zrec_frame;

typedef struct {
    zrec_rgb *pixels;
    size_t capacity;  // In pixels, including any spare space.
} zrec_output;

// Zero-based index. Offsets are in pixels.
bool zrec_halton_jitter(uint32_t index, zrec_vec2 *offset);

// Packed row-major arrays. Output must be disjoint from all inputs.
// On failure, clear the entire supplied output span and return false.
// Motion points from the current pixel to its previous position in pixels.
bool zrec_taa_resolve(zrec_frame current, const zrec_vec2 *motion,
                      const zrec_rgb *history, const float *prev_depth,
                      float alpha, float depth_tol, zrec_output out);

// One pass. Supply unit normals, step 1, 2 or 4, and positive scales.
bool zrec_atrous_denoise(zrec_frame current, const zrec_normal *normals,
                         unsigned step_size, float sigma_luma,
                         float sigma_normal, float sigma_depth, zrec_output out);

#endif
