/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZSKINMESH_H
#define ZSKINMESH_H

/* Deformation of indexed triangle meshes: sparse morph targets, four-bone
 * skinning (linear-blend or dual-quaternion) and smooth normals/tangents.
 * Intended order: morph, then skin, then recompute.
 *
 * All arrays are caller-owned and nothing is allocated. Output arrays must not
 * overlap inputs or each other; identical pointers are refused with ZSK_E_ARG
 * before anything is written. Every other failure with usable output pointers
 * leaves the whole output zeroed. */

#include <stdint.h>

#define ZSK_MAX_BONES 64u
#define ZSK_MORPH_CHANNELS 52u
#define ZSK_INFLUENCES 4u
#define ZSK_WEIGHT_ONE 65535u /* skin weights of a vertex sum to this */
#define ZSK_MORPH_ONE 1000u   /* full-strength morph weight */

typedef enum {
    ZSK_OK = 0,
    ZSK_E_ARG,       /* null, empty, over limit or aliased arguments */
    ZSK_E_NONFINITE, /* NaN or infinity in input or result */
    ZSK_E_BONE,      /* bone index out of range or rotation not unit */
    ZSK_E_WEIGHT,    /* skin weight sum or morph weight out of range */
    ZSK_E_INDEX      /* vertex, triangle or delta range out of bounds */
} zsk_status;

typedef struct { float x, y, z; } zsk_vec3;
typedef struct { float u, v; } zsk_uv;
typedef struct { float x, y, z, w; } zsk_tangent; /* w: handedness, +1 or -1 */

/* Rigid bind-to-pose transform: unit quaternion (x,y,z,w), then translation.
 * Squared rotation length must be within 1e-5 of one. */
typedef struct {
    float rotation[4];
    zsk_vec3 translation;
} zsk_bone;

typedef struct {
    uint8_t bone[ZSK_INFLUENCES];
    uint16_t weight[ZSK_INFLUENCES];
} zsk_influence;

typedef struct {
    const zsk_bone *bones;
    uint32_t bone_count;           /* 1..ZSK_MAX_BONES */
    const zsk_influence *influence; /* one per vertex */
} zsk_rig;

typedef struct {
    const zsk_vec3 *position;
    const zsk_vec3 *normal;
    uint32_t count;
} zsk_vertices;

typedef struct {
    zsk_vec3 *position;
    zsk_vec3 *normal;
} zsk_output;

typedef struct {
    uint32_t vertex;
    zsk_vec3 position, normal; /* offsets at full strength */
} zsk_delta;

typedef struct {
    uint32_t first, count; /* range in zsk_morphs.delta */
} zsk_channel;

typedef struct {
    const zsk_delta *delta;
    uint32_t delta_count;
    zsk_channel channel[ZSK_MORPH_CHANNELS];
} zsk_morphs;

typedef struct {
    const zsk_vec3 *position;
    const zsk_uv *uv; /* needed only when tangents are requested */
    uint32_t vertex_count;
    const uint32_t *index; /* counter-clockwise triangles */
    uint32_t index_count;  /* multiple of three */
} zsk_surface;

/* Linear-blend skinning. Normals are blended rotations, renormalised; one
 * that cancels out is returned as zero. */
zsk_status zsk_skin_lbs(const zsk_rig *rig, const zsk_vertices *in,
                        const zsk_output *out);

/* Dual-quaternion skinning with hemisphere alignment to the heaviest bone. */
zsk_status zsk_skin_dqs(const zsk_rig *rig, const zsk_vertices *in,
                        const zsk_output *out);

/* out = in + sum over channels of weight/1000 * delta. Channels with weight
 * zero are still range-checked. Morphed normals are renormalised.
 * Cancellation falls back to the normalised input, or zero for zero input. */
zsk_status zsk_apply_morphs(const zsk_morphs *morphs,
                            const uint16_t weight[ZSK_MORPH_CHANNELS],
                            const zsk_vertices *in, const zsk_output *out);

/* Area-weighted unit normals, and unit tangents when tangent is non-null.
 * Degenerate triangles add nothing; a vertex with no contribution gets +Z. */
zsk_status zsk_recompute_normals(const zsk_surface *surface, zsk_vec3 *normal,
                                 zsk_tangent *tangent);

#endif
