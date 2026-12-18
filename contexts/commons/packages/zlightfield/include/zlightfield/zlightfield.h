/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZLIGHTFIELD_H
#define ZLIGHTFIELD_H

#include <stddef.h>
#include <stdint.h>

typedef struct { double x, y, z; } zl_vec;
typedef struct { double u, v; } zl_uv;
typedef struct { zl_vec rgb, normal; double depth; } zl_texel;
typedef struct {
    const zl_vec *centers;
    const zl_texel *atlas;
    const double *minimum;
    size_t count, side;
} zl_volume;
typedef struct { zl_vec origin, direction; double limit, thickness; } zl_ray;
typedef struct {
    zl_vec position, normal, rgb;
    double distance;
    size_t contributors;
} zl_hit;

bool zl_encode(zl_vec direction, zl_uv *uv);
bool zl_decode(zl_uv uv, zl_vec *direction);
bool zl_build(zl_volume *volume, const zl_vec *centers, size_t count, size_t side,
              const zl_texel *atlas, size_t texels, double *minimum, size_t capacity);
zl_vec zl_sample(const zl_volume *volume, size_t probe, zl_vec direction);
zl_hit zl_trace(const zl_volume *volume, zl_ray ray);
zl_vec zl_gather(const zl_volume *volume, zl_ray ray, zl_vec normal,
                 double roughness, unsigned samples, unsigned bounces, double gain);
uint64_t zl_digest(zl_hit hit);

/* X fastest, then Y, then Z. Nonzero cells block all rays. For each
 * occupied cell return nearest occupied indices in +X,-X,+Y,-Y,+Z,-Z
 * order. Empty cells and misses have UINT32_MAX. Use disjoint arrays. */
bool zl_visibility(uint32_t nx, uint32_t ny, uint32_t nz, size_t count,
                   const uint8_t *opaque, uint32_t (*links)[6]);

#endif
