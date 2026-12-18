// SPDX-License-Identifier: Apache-2.0
#ifndef ZSIMPLIFY_H
#define ZSIMPLIFY_H

#include <stddef.h>
#include <stdint.h>

typedef struct { float xyz[3]; } zsim_point;
typedef struct { uint32_t v[3]; } zsim_face;
typedef struct { float q[10]; } zsim_quadric;
typedef struct {
    zsim_quadric quadric;
    bool locked;
    unsigned links;
} zsim_work;

typedef struct {
    zsim_point *points;
    size_t vertices;
    zsim_face *faces;
    size_t triangles;
    const uint8_t *locked_vertex_mask;
    zsim_work *work;
    size_t capacity;
} zsim_mesh;

typedef struct {
    double peak_qem;
    double distance_bound;
    size_t collapses;
    bool reached;
} zsim_result;

typedef struct {
    double center[3], radius, error;
} zsim_cluster;

// In place. On success triangles counts the live prefix. Vertex IDs stay stable.
bool zsim_simplify(zsim_mesh *mesh, size_t target, float boundary_weight,
                   zsim_result *result);
uint64_t zsim_digest(const zsim_mesh *mesh);

// Leaf points may include unused vertices. Pass peak_qem and distance_bound
// from the same reduction to enclose its children and propagate both bounds.
bool zsim_leaf(const zsim_point *points, size_t count, zsim_cluster *out);
bool zsim_parent(const zsim_cluster *children, size_t count, double peak_qem,
                 double distance_bound, zsim_cluster *out);

#endif
