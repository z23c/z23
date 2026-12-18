/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZRT_INTERNAL_H
#define ZRT_INTERNAL_H

#include "zroadterrain/zroadterrain.h"
#include <math.h>

/* Bound arithmetic in projections, grade limits and volume accumulation. */
#define ZRT_MAX_MAGNITUDE 0x1p100
#define ZRT_MIN_DISTANCE 0x1p-100

enum zcontract_err zrt_validate(zrt_grid grid, const struct zcontract_vec3d *points,
                                 size_t count, zrt_options options);
bool zrt_overlap(const void *a, size_t a_size, const void *b, size_t b_size);
void zrt_raster(zrt_grid grid, const struct zcontract_vec3d *points, size_t count,
                zrt_options options, const zrt_segment *segments,
                double *destination, uint8_t *mask, zrt_segment *volumes,
                zrt_earthwork *total);

#endif
