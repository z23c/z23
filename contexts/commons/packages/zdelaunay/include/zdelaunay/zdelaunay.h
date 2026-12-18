/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZDELAUNAY_H
#define ZDELAUNAY_H
#include <stddef.h>
#include <stdint.h>

enum { ZD_MAX = 256, ZD_FACES = 2 * ZD_MAX + 1, ZD_CELL = ZD_MAX + 4 };
typedef struct { double x, y; } zd_point;
typedef struct { int v[3], across[3]; } zd_triangle;
typedef struct {
    int count, faces, boundary;
    zd_point site[ZD_MAX];
    zd_triangle face[ZD_FACES];
    int hull[ZD_MAX];
} zd_mesh;

typedef struct { int n; double term[16]; } zd_area;
typedef struct {
    int face;
    double weight[3];
    zd_area numerator[3], denominator;
} zd_hit;
typedef struct { int count; zd_point vertex[ZD_CELL]; } zd_polygon;

/* Positive for a left turn and for interior to a counterclockwise circle.
   Use binary64 round-to-nearest.
   Finite nonzero coordinate magnitudes must lie in [2^-180, 2^180]. */
int zd_orient2d(zd_point a, zd_point b, zd_point c);
int zd_incircle(zd_point a, zd_point b, zd_point c, zd_point d);
/* Read meshes unchanged after a successful build. Outputs must be disjoint. */
bool zd_build(zd_mesh *mesh, const zd_point *points, size_t count);
bool zd_locate(const zd_mesh *mesh, zd_point query, int start, zd_hit *out);
bool zd_circumcenter(const zd_mesh *mesh, int face, zd_point *out);
bool zd_clip_cell(const zd_mesh *mesh, int site, zd_point lo, zd_point hi, zd_polygon *out);
#endif
