/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZMETABALL_H
#define ZMETABALL_H
#include <stddef.h>
#include <stdint.h>

typedef struct { double x, y, z; } zm_vec;
typedef struct { double value; zm_vec gradient; } zm_sample;
typedef zm_sample (*zm_field)(zm_vec p, const void *data);
typedef struct { zm_vec center; double radius, weight; } zm_ball;
typedef struct { const zm_ball *balls; size_t count; double level; } zm_cloud;
typedef enum { ZM_UNION, ZM_INTERSECTION, ZM_DIFFERENCE } zm_op;

zm_sample zm_metaballs(zm_vec p, const void *cloud);
zm_sample zm_csg(zm_sample a, zm_sample b, zm_op op);

typedef struct { zm_vec p, n; } zm_vertex;
typedef struct { size_t a, b, c; } zm_triangle;
typedef struct {
    zm_vertex *vertices;
    zm_triangle *faces;
    size_t vertex_capacity, face_capacity;
    size_t nv, nf;
} zm_mesh;

typedef struct { double value; size_t id[8]; } zm_node;
typedef struct {
    zm_vec origin;
    double step;
    size_t cells;
    zm_field field;
    const void *data;
    zm_node *nodes;
    size_t capacity;
} zm_grid;

bool zm_qef(const zm_vertex *planes, size_t count, zm_vec lo, zm_vec hi, zm_vec *point);
bool zm_march(zm_grid grid, zm_mesh *mesh);
bool zm_dual(zm_grid grid, zm_mesh *mesh);

typedef struct { size_t a, b; unsigned state; bool used; } zm_edge;
typedef struct { double volume; size_t edges; int64_t euler; } zm_stats;
bool zm_measure(const zm_mesh *mesh, zm_edge *table, size_t capacity, zm_stats *stats);
#endif
