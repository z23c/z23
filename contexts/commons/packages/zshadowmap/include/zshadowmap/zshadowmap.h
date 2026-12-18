/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZSHADOWMAP_H
#define ZSHADOWMAP_H

#include <stddef.h>
#include <stdint.h>

typedef struct { double x, y, z; } zsm_vec;

typedef struct {
    zsm_vec eye, forward, light, light_up;
    double near_z, far_z, tan_half_y, aspect;
    uint32_t resolution;
} zsm_slice;

typedef struct {
    zsm_vec x, y, z;          /* Project world points by dot product. */
    zsm_vec center;           /* Sphere center in world coordinates. */
    double radius, texel;
    zsm_vec min, max;         /* Orthographic bounds in light coordinates. */
} zsm_ortho;

typedef struct {
    const double *depth;
    size_t capacity;          /* Number of elements in row-major storage. */
    uint32_t width, height, samples;
    double x, y, search;      /* Texels, with integer pixel centers. */
    double receiver, bias, light_width, texel, rotation;
    bool directional;
} zsm_query;

typedef struct {
    uint32_t blockers;
    double blocker_depth, penumbra, visibility;
} zsm_result;

typedef struct {
    zsm_vec offset;
    double depth;
} zsm_bias;

bool zsm_splits(double near_z, double far_z, double lambda, uint32_t count,
                double *edges, size_t capacity);
bool zsm_fit(const zsm_slice *slice, zsm_ortho *out);
bool zsm_pcss(const zsm_query *query, zsm_result *out);
bool zsm_offset(zsm_vec normal, zsm_vec to_light, double slope_scale,
                double normal_scale, double limit, zsm_bias *out);
bool zsm_blend(double depth, double start, double end, double *factor);

#endif
