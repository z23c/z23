/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZPTBAKE_H
#define ZPTBAKE_H
#include <stddef.h>
#include <stdint.h>

typedef struct { double x, y, z; } zpt_vec;
typedef struct { double u, v; } zpt_uv;
typedef struct {
    zpt_vec p[3];
    zpt_uv uv2[3];
    double rho, emission;
} zpt_triangle;

typedef struct {
    zpt_vec position, normal;
    double sum, correction;
    uint32_t samples, gutter;
} zpt_texel;

typedef struct {
    size_t width, height;
    size_t x, y, w, h;
    uint32_t first, count, seed;
    bool nee;
} zpt_job;

/* Full atlas stride. First zero initializes the rectangle, otherwise append. */
bool zptbake(const zpt_triangle *mesh, size_t n, zpt_job job,
             zpt_texel *atlas, size_t capacity);
/* Apply once after baking. A zero sample count marks an empty cell. */
bool zptbake_dilate(zpt_texel *atlas, size_t capacity, size_t width,
                    size_t height, uint32_t radius);
#endif
