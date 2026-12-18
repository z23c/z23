/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZUVUNWRAP_H
#define ZUVUNWRAP_H

#include <stddef.h>
#include <stdint.h>

typedef struct { double x, y, z; } zuv_point;
typedef struct { double u, v; } zuv_uv;
typedef struct { size_t i[3]; } zuv_triangle;
typedef struct { double signed_area, ratio, stretch; } zuv_metric;

typedef struct {
    zuv_uv residual, direction, product;
    size_t head, parent, boundary;
    double diagonal;
} zuv_vertex_work;

typedef struct {
    zuv_uv gradient[3];
    size_t next[3], opposite[3];
} zuv_face_work;

typedef struct {
    size_t a, b, iterations, flips;
    double scale;
} zuv_result;

typedef enum {
    ZUV_OK, ZUV_INVALID, ZUV_TOPOLOGY, ZUV_GEOMETRY, ZUV_NUMERIC
} zuv_status;

/* Pass SIZE_MAX twice for automatic pins. All buffers must be disjoint.
   Vertex capacity covers uv and vertices. Face capacity covers metrics and faces. */
zuv_status zuv_unwrap(const zuv_point *points, size_t n,
                      const zuv_triangle *triangles, size_t count,
                      size_t a, size_t b, zuv_uv *uv, zuv_vertex_work *vertices,
                      size_t vertex_capacity, zuv_metric *metrics, zuv_face_work *faces,
                      size_t face_capacity, zuv_result *result);

/* Three points and three corresponding texture coordinates. */
zuv_status zuv_measure(const zuv_point points[3], const zuv_uv uv[3], zuv_metric *metric);

#endif
