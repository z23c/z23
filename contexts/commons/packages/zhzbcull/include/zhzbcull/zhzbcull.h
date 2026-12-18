/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZHZBCULL_H
#define ZHZBCULL_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
    float *data;
    size_t count;
    uint32_t width, height;
} zhzbcull_image;

typedef struct { float lo[3], hi[3]; } zhzbcull_box;
typedef struct { double left, bottom, right, top, nearest; bool valid; } zhzbcull_rect;
typedef struct { float x, y; double z; } zhzbcull_vertex;

/* Counts are in floats. Zero means invalid dimensions. */
size_t zhzbcull_size(uint32_t width, uint32_t height);
bool zhzbcull_build(zhzbcull_image pyramid, const float *base, size_t count);

/* Row-major world to clip transform, depth in [0,w]. */
zhzbcull_rect zhzbcull_project(const float matrix[16], const zhzbcull_box *box);
bool zhzbcull_occluded(zhzbcull_image pyramid, zhzbcull_rect rect);

/* Pixel coordinates. Only fully covered pixels receive the farthest corner depth. */
bool zhzbcull_triangle(zhzbcull_image image, const zhzbcull_vertex vertices[3]);

/* Clear and rasterize opaque solid boxes for this view. Inputs must be disjoint
 * from the base. Degenerate, unsafe and near-crossing blockers are skipped. */
bool zhzbcull_interiors(zhzbcull_image base, const float matrix[16],
                         const zhzbcull_box *solids, size_t count);

#endif
