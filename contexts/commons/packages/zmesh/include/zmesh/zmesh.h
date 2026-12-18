/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZMESH_H
#define ZMESH_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* One vertex is position, normal, uv, and tangent (xyz + handedness w).
 * Storage is entirely caller-owned. The library never allocates. */

typedef struct zmesh_vertex {
    float pos[3];
    float nrm[3];
    float uv[2];
    float tan[4];
} zmesh_vertex;

typedef struct zmesh_buf {
    zmesh_vertex *verts;
    uint32_t vert_cap;
    uint32_t vert_count;
    uint32_t *indices;
    uint32_t index_cap;
    uint32_t index_count;
} zmesh_buf;

typedef struct zmesh_bounds {
    float aabb_min[3];
    float aabb_max[3];
    float center[3];
    float radius;
} zmesh_bounds;

/* 0 on success, -1 on rejection. A rejected generator leaves the buffer
 * counts unchanged. Weld rewrites positions' duplicates in place and clears
 * tangents. Normals and tangents read the current index list. Bounds are
 * centered in double; a non-finite float center or radius is rejected.
 * LOD welds only when the ratio is below 1. Ratio 1 keeps every triangle
 * when the mesh is already a manifold (each edge is used at most twice and
 * each vertex umbrella is one edge-connected fan). A non-manifold mesh, and
 * any ratio below 1, drops triangles so the kept prefix is one fan per
 * vertex. */

int zmesh_gen_box(zmesh_buf *mesh, float sx, float sy, float sz);
int zmesh_gen_uv_sphere(zmesh_buf *mesh, float radius,
                        uint32_t stacks, uint32_t slices);
int zmesh_gen_cylinder(zmesh_buf *mesh, float radius, float height,
                       uint32_t slices);
int zmesh_gen_plane(zmesh_buf *mesh, float width, float depth,
                    uint32_t seg_x, uint32_t seg_z);
int zmesh_gen_torus(zmesh_buf *mesh, float major, float minor,
                    uint32_t seg_major, uint32_t seg_minor);

int zmesh_compute_normals(zmesh_buf *mesh);
int zmesh_compute_tangents(zmesh_buf *mesh);
int zmesh_compute_bounds(const zmesh_buf *mesh, zmesh_bounds *out);
int zmesh_weld_vertices(zmesh_buf *mesh, float epsilon);
int zmesh_simplify_lod(zmesh_buf *mesh, float triangle_ratio);

uint32_t zmesh_triangle_count(const zmesh_buf *mesh);
uint64_t zmesh_digest(const zmesh_buf *mesh);

#ifdef __cplusplus
}
#endif

#endif /* ZMESH_H */
