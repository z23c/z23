/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZSHADOWVOL_H
#define ZSHADOWVOL_H
#include <stddef.h>
#include <stdint.h>

typedef struct { double x, y, z; } zv_vec;
typedef struct { size_t v[3]; } zv_tri;
typedef struct { size_t a, b; } zv_edge;
typedef enum { ZV_SUN, ZV_POINT } zv_kind;
typedef struct { zv_kind kind; zv_vec light; double distance; } zv_light;
typedef struct {
    const zv_vec *vertices;
    size_t nv;
    const zv_tri *faces;
    size_t nf;
} zv_mesh;

typedef struct {
    size_t neighbor[3];
    zv_tri cap;
    bool lit;
} zv_face;
typedef struct {
    zv_vec *vertices;
    size_t vertex_capacity;
    zv_tri *faces;
    size_t face_capacity;
    zv_edge *edges;
    size_t edge_capacity;
    zv_face *adj;
    size_t adj_capacity;
    size_t nv, nf, ne;
    uint64_t silhouette_digest, volume_digest;
} zv_volume;

typedef struct { int64_t pass, fail; } zv_counts;

bool zv_build(zv_mesh mesh, zv_light light, zv_volume *out);
bool zv_query(const zv_volume *volume, zv_vec eye, zv_vec point, zv_counts *out);

#endif
