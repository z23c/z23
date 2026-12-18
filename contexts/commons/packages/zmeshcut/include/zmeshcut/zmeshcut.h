/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZMESHCUT_H
#define ZMESHCUT_H
#include <stddef.h>

typedef struct { double x, y, z; } zm_vec;
typedef struct { zm_vec p, normal; double u, v; } zm_vertex;
typedef struct { zm_vertex v[3]; } zm_triangle;
typedef struct {
    double volume;
    zm_vec center;
    double inertia[3][3];
} zm_mass;
typedef struct {
    zm_triangle *faces;
    size_t capacity, count, cap_count;
    zm_mass mass;
} zm_mesh;

typedef struct {
    zm_vec a, b;
    double x, y;
    size_t next;
    bool linked, active;
} zm_edge;

typedef enum { ZM_OK, ZM_INVALID, ZM_CAPACITY, ZM_RANGE, ZM_TOPOLOGY } zm_status;

zm_status zm_measure(const zm_triangle *faces, size_t count, zm_mass *mass);
zm_status zm_split(const zm_triangle *faces, size_t count, zm_vec n, double d,
                   zm_mesh *positive, zm_mesh *negative, zm_edge *work, size_t slots);
#endif
