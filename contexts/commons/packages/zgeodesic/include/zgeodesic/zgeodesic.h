/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZGEODESIC_H
#define ZGEODESIC_H

#include <stddef.h>

typedef struct { double x, y, z; } zg_point;
typedef struct { size_t v[3]; } zg_triangle;
typedef struct {
    double mass, curvature, distance;
    size_t owner;
    double x, r, p, ap;
    size_t head;
} zg_vertex;

typedef struct {
    size_t v[3], next[3];
    double weight[3], length[3], area;
    zg_point gradient[3];
} zg_face;

typedef struct {
    zg_vertex *vertices;
    zg_face *faces;
    size_t n, m;
    double time;
} zg_mesh;

typedef enum { ZG_BARYCENTRIC, ZG_VORONOI } zg_mass;

bool zg_build(zg_mesh *mesh, const zg_point *points, size_t n,
              const zg_triangle *triangles, size_t m,
              zg_vertex *vertices, size_t vertex_capacity,
              zg_face *faces, size_t face_capacity, zg_mass mode);
bool zg_apply(const zg_mesh *mesh, const double *field, double *result, size_t count);
bool zg_distance(zg_mesh *mesh, const size_t *sources, size_t count);
size_t zg_path(const zg_mesh *mesh, size_t start, size_t *path, size_t capacity);

#endif
