/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZSLICE3D_H
#define ZSLICE3D_H

#include <stdint.h>

#define ZSL_MAX_TRIS 512
#define ZSL_MAX_VERTS (ZSL_MAX_TRIS * 3)

typedef enum {
    ZSL_SPLIT_OK = 0,      /* success */
    ZSL_SPLIT_MISSED = 1,  /* no vertex on one side of the plane */
    ZSL_ERR_INVALID = 2,   /* null, alias, non-finite or out-of-range input */
    ZSL_ERR_CAPACITY = 3,  /* more than ZSL_MAX_TRIS triangles */
    ZSL_ERR_OPEN = 4       /* open cut boundary or no positive volume */
} zsl_status;

typedef struct {
    float pos[3];
    float normal[3];
    float rgba[4];
} zsl_vertex;

/* Unindexed triangle list, counter-clockwise seen from outside.
 * Closed meshes must repeat shared positions bit for bit. */
typedef struct {
    uint32_t tri_count;
    zsl_vertex v[ZSL_MAX_VERTS];
} zsl_mesh;

/* world = center + rotate(orient, local - local_origin) */
typedef struct {
    float local_origin[3];
    float center[3];
    float velocity[3];
    float omega[3];  /* angular velocity, radians per second */
    float orient[4]; /* unit quaternion w, x, y, z */
} zsl_body;

typedef struct {
    zsl_body pos;
    zsl_body neg;
} zsl_halves;

/* Every function returns a zsl_status and zeroes its outputs on any status
 * other than ZSL_SPLIT_OK. Outputs must be disjoint from inputs and each
 * other. A slice output aliasing the source mesh preserves that mesh. */

/* Striped prolate ellipsoid, long axis along x. */
zsl_status zsl_make_watermelon(const float center[3], float radius,
                               float half_length, zsl_mesh *out);

/* out_pos receives the side the normal points to, out_neg the other. Both are
 * capped with cap_rgba plus dark flecks. The cap is a fan about the cut
 * centroid: exact for star-shaped cross-sections (every convex solid and its
 * slices). Non-star-shaped cuts may have overlapping cap triangles.
 * Reject open or non-manifold edges and relative volume errors >= 1e-4. */
zsl_status zsl_slice_mesh(const zsl_mesh *in, const float plane_point[3],
                          const float plane_normal[3], const float cap_rgba[4],
                          zsl_mesh *out_pos, zsl_mesh *out_neg);

/* Signed volume and volume centroid of a closed mesh. */
zsl_status zsl_mesh_measure(const zsl_mesh *mesh, float *volume,
                            float centroid[3]);

/* Separate the halves at +/-speed along the normal, carry the part of swing
 * that lies in the cut plane, and spin them in opposite directions. */
zsl_status zsl_halves_launch(const zsl_mesh *pos_mesh, const zsl_mesh *neg_mesh,
                             const float plane_normal[3], const float swing[3],
                             float speed, float spin, zsl_halves *out);

/* One tick of gravity and floor bounce; 0 < dt <= 0.1. No mesh vertex ends
 * below y = 0. */
zsl_status zsl_halves_step(zsl_halves *halves, const zsl_mesh *pos_mesh,
                           const zsl_mesh *neg_mesh, float dt);

/* World position of a mesh-local point, for drawing. */
zsl_status zsl_body_point(const zsl_body *body, const float local[3],
                          float world[3]);

#endif
