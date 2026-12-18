/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZRAYGRID_H
#define ZRAYGRID_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
    double origin[3], direction[3], max_t;
} zr_ray;

typedef struct {
    uint32_t size[3];
    const uint8_t *cells;
    size_t capacity;
    uint8_t *bricks;
    size_t brick_capacity;
} zr_grid;

typedef struct {
    uint32_t cell[3];
    double t, normal[3];
    uint64_t steps;
} zr_hit;

typedef enum { ZR_INVALID = -1, ZR_MISS, ZR_HIT, ZR_LIMIT } zr_result;
typedef double (*zr_field)(const double point[3], const void *context);
typedef struct {
    zr_field field;
    const void *context;
    double epsilon, normal_step, omega;
    uint32_t budget;
} zr_trace;

bool zr_build(const zr_grid *grid);
zr_result zr_cast(const zr_grid *grid, const zr_ray *ray, bool skip, zr_hit *out);
zr_result zr_march(const zr_trace *trace, const zr_ray *ray, zr_hit *out);
uint64_t zr_digest(uint64_t seed, zr_result result, zr_hit hit);

#endif
