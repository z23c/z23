/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZHUMANMESH_H
#define ZHUMANMESH_H

/* Procedural lofted humanoid mesh with skin weights. All storage is the
 * caller's; nothing is allocated. Space: metres, +Y up, +Z forward, the
 * character's left is +X, soles at y = 0. Front faces wind counter-clockwise.
 * Parts are closed shells that overlap at the joints (not one welded surface),
 * and each pair of left and right parts shares one UV column. */

#include <stdbool.h>
#include <stdint.h>

/* The 24-joint order used by bone_idx. */
enum zhm_joint {
    ZHM_PELVIS, ZHM_SPINE1, ZHM_SPINE2, ZHM_CHEST, ZHM_NECK, ZHM_HEAD,
    ZHM_L_CLAVICLE, ZHM_L_SHOULDER, ZHM_L_ELBOW, ZHM_L_WRIST, ZHM_L_HAND,
    ZHM_R_CLAVICLE, ZHM_R_SHOULDER, ZHM_R_ELBOW, ZHM_R_WRIST, ZHM_R_HAND,
    ZHM_L_HIP, ZHM_L_KNEE, ZHM_L_ANKLE, ZHM_L_TOE,
    ZHM_R_HIP, ZHM_R_KNEE, ZHM_R_ANKLE, ZHM_R_TOE,
    ZHM_JOINT_COUNT
};

enum { ZHM_DETAIL_MAX = 2 };

struct zhm_vertex {
    float pos[3], normal[3], uv[2];
    uint8_t rgba[4], bone_idx[4];
    float bone_w[4];
};

struct zhm_tri { uint32_t v[3]; };

struct zhm_params {
    float height_m;                       /* 1.4 .. 2.2 */
    float shoulder, chest, waist, hip;    /* width multipliers, 0.8 .. 1.3 */
    float jaw_width, nose_bridge;         /* head morphs, 0 .. 1 */
    float brow_ridge, cheekbone;          /* head morphs, 0 .. 1 */
    uint32_t detail;                      /* 0 .. ZHM_DETAIL_MAX */
    uint8_t skin[4], hair[4], jacket[4], pants[4], shoe[4], iris[4];
};

struct zhm_mesh {
    struct zhm_vertex *verts;
    struct zhm_tri *tris;
    uint32_t vert_cap, tri_cap;
    uint32_t vert_count, tri_count;
};

/* Fills a medium build at 1.75 m, detail 1. */
bool zhm_default_params(struct zhm_params *p);

/* Exact output size for a detail level in distinct outputs. Zeroes both outputs on failure. */
bool zhm_required_counts(uint32_t detail, uint32_t *verts, uint32_t *tris);

/* On failure both counts are zero and the buffers are untouched. */
bool zhm_build_humanoid(const struct zhm_params *p, struct zhm_mesh *mesh);

/* Finite vertices, unit normals, weights summing to one, in-range non-degenerate
 * triangles and a bounding height within 5 percent of height_m. */
bool zhm_validate_mesh(const struct zhm_mesh *mesh, float height_m);

#endif
