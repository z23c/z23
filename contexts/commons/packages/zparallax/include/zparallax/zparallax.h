/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZPARALLAX_H
#define ZPARALLAX_H

#include <stddef.h>

typedef struct { double u, v; } zp_uv;
typedef struct { double x, y, z; } zp_vec;
typedef struct { const double *data; size_t width, height, count; } zp_map;
typedef struct { zp_vec t, b, n; double sign; } zp_frame;
typedef struct { zp_uv uv; double depth; } zp_hit;
typedef struct {
    double scale, curvature;
    unsigned layers, refinements;
    bool binary;
} zp_trace;
typedef enum { ZP_INVALID, ZP_MISS, ZP_HIT } zp_result;
typedef enum { ZP_CENTRAL, ZP_SOBEL } zp_filter;

zp_result zp_parallax(zp_map map, zp_uv start, zp_vec view, zp_trace trace, zp_hit *out);
bool zp_shadow(zp_map map, zp_hit hit, zp_vec light, double scale,
               double softness, unsigned steps, double *visibility);
bool zp_basis(zp_vec dx, zp_vec dy, zp_uv duvdx, zp_uv duvdy, zp_vec normal, zp_frame *out);
bool zp_perturb(zp_frame frame, zp_vec local, zp_vec *out);
bool zp_normals(zp_map map, double scale, zp_filter filter, zp_vec *out, size_t capacity);

#endif
