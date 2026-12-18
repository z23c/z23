/* SPDX-License-Identifier: Apache-2.0
 *
 * zanim — skeletal animation, procedural meshes, PBR descriptor.
 * Caller-owned storage only. No allocation. 0 success, -1 reject.
 */
#ifndef ZANIM_H
#define ZANIM_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct zanim_vec3 {
    float x, y, z;
} zanim_vec3;

typedef struct zanim_quat {
    float x, y, z, w;
} zanim_quat;

typedef struct zanim_trs {
    zanim_vec3 t;
    zanim_quat r;
    zanim_vec3 s;
} zanim_trs;

typedef struct zanim_bone {
    int32_t parent_idx; /* -1 root; else a strictly earlier bone */
    zanim_trs bind;
} zanim_bone;

typedef struct zanim_key {
    float time;
    zanim_trs pose;
} zanim_key;

typedef struct zanim_channel {
    const zanim_key *keys;
    uint32_t count;
} zanim_channel;

enum zanim_sample_mode {
    ZANIM_SAMPLE_CLAMP = 0,
    ZANIM_SAMPLE_LOOP = 1
};

typedef struct zmesh_vertex {
    float px, py, pz;
    float nx, ny, nz;
    float u, v;
} zmesh_vertex;

enum zmaterial_alpha {
    ZMATERIAL_ALPHA_OPAQUE = 0,
    ZMATERIAL_ALPHA_MASK = 1,
    ZMATERIAL_ALPHA_BLEND = 2
};

typedef struct zmaterial {
    float base_color[4];
    float metallic;
    float roughness;
    float emissive[3];
    int32_t alpha_mode;
    int32_t double_sided;
} zmaterial;

typedef struct zanim_dq {
    zanim_quat real, dual;
} zanim_dq;

/* Rigid inputs have unit scale and finite, nonzero rotations. */
int zanim_dq_from_trs(zanim_trs pose, zanim_dq *out);
int zanim_dq_to_trs(zanim_dq dq, zanim_trs *out);
/* Four palette entries, weights in [0,1] with positive sum. */
int zanim_skin4(const zanim_dq palette[4], const float weights[4],
                zanim_vec3 point, zanim_vec3 normal,
                zanim_vec3 *position_out, zanim_vec3 *normal_out);

/* Local bind and animated poses. Distinct output arrays of count elements.
 * Palette entries map model-space bind vertices to animated model space. */
int zanim_fk(const zanim_bone *bones, const zanim_trs *local, uint32_t count,
             zanim_trs *model, zanim_dq *palette);
/* mask and weight in [0,1]. Additive layers contain local deltas.
 * Out may equal base. Zero effective weight copies the base unchanged. */
int zanim_layer(const zanim_trs *base, const zanim_trs *layer, const float *mask,
                uint32_t count, float weight, bool additive, zanim_trs *out);

/* Frame-major rigid arrays of bones * frames poses, disjoint from blob.
 * Size returns zero on invalid dimensions. Decode requires exact byte length. */
size_t zanim_clip_size(uint32_t bones, uint32_t frames);
int zanim_encode(const zanim_trs *poses, uint32_t bones, uint32_t frames,
                 uint8_t *blob, size_t capacity);
int zanim_decode(const uint8_t *blob, size_t length, uint32_t bones,
                 uint32_t frames, zanim_trs *poses);
/* CRC-32 of bytes for deterministic regression and corruption checks. */
uint32_t zanim_digest(const uint8_t *bytes, size_t length);

/* parent_idx == -1 or parent_idx < bone index, bind pose finite. */
int zanim_validate_skeleton(const zanim_bone *bones, uint32_t count);

/* One channel per bone. Timestamps finite and non-decreasing. */
int zanim_sample_clip(const zanim_channel *channels, uint32_t bone_count,
                      float time, int mode, zanim_trs *out);

/* weight in [0, 1]. Shortest-path quaternion blend. */
int zanim_blend_poses(const zanim_trs *a, const zanim_trs *b, uint32_t count,
                      float weight, zanim_trs *out);

/* local TRS to world TRS. bones must already be topological. */
int zanim_eval_world_poses(const zanim_bone *bones, const zanim_trs *local,
                           uint32_t count, zanim_trs *world);

/* Preserve |mid-root| and |tip-mid|. Clamp unreachable targets. */
int zanim_solve_2bone_ik(zanim_vec3 root, zanim_vec3 mid, zanim_vec3 tip,
                         zanim_vec3 target, zanim_vec3 pole,
                         zanim_vec3 *out_mid, zanim_vec3 *out_tip);

/* Centered box. 24 vertices, 36 indices. sx,sy,sz are full extents. */
int zmesh_gen_box(float sx, float sy, float sz,
                  zmesh_vertex *verts, uint32_t vert_cap,
                  uint32_t *indices, uint32_t index_cap,
                  uint32_t *out_verts, uint32_t *out_indices);

/* UV sphere. verts = (stacks+1)*(slices+1), indices = stacks*slices*6. */
int zmesh_gen_uv_sphere(float radius, uint32_t stacks, uint32_t slices,
                        zmesh_vertex *verts, uint32_t vert_cap,
                        uint32_t *indices, uint32_t index_cap,
                        uint32_t *out_verts, uint32_t *out_indices);

/* XZ grid, normal +Y. verts = (seg_x+1)*(seg_z+1), indices = seg_x*seg_z*6. */
int zmesh_gen_grid(float width, float depth, uint32_t seg_x, uint32_t seg_z,
                   zmesh_vertex *verts, uint32_t vert_cap,
                   uint32_t *indices, uint32_t index_cap,
                   uint32_t *out_verts, uint32_t *out_indices);

/* Area-weighted normals from triangles. Zero-area verts become +Y. */
int zmesh_recompute_normals(zmesh_vertex *verts, uint32_t vert_count,
                            const uint32_t *indices, uint32_t index_count);

/* Position bounds. Empty or non-finite positions fail. */
int zmesh_compute_aabb(const zmesh_vertex *verts, uint32_t count,
                       zanim_vec3 *min_out, zanim_vec3 *max_out);

/* Finite components in [0, 1], alpha_mode 0..2, double_sided 0 or 1. */
int zmaterial_validate(const zmaterial *m);

/* One JSON object. Truncation or rejection stores buf[0] = 0 when cap > 0. */
int zmaterial_to_json(const zmaterial *m, char *buf, size_t cap);

#ifdef __cplusplus
}
#endif

#endif /* ZANIM_H */
