/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZMESHLET_H
#define ZMESHLET_H

#include <stddef.h>
#include <stdint.h>

#define ZMESHLET_MAX_VERTS 64u
#define ZMESHLET_MAX_TRIS 124u

struct zmsh_vec3 { float x, y, z; };

struct zmsh_meshlet {
    uint32_t vert_offset, vert_count, tri_offset, tri_count;
    float bounds_center[3], bounds_radius;
    float cone_apex[3], cone_axis[3], cone_cutoff;
    float lod_error, parent_error;
    uint32_t lod_level;
};

struct zmsh_frustum { float planes[6][4]; };
struct zmsh_indirect_cmd {
    uint32_t index_count, instance_count, first_index, base_vertex, first_instance;
};

/* Supply distinct typed buffers. Local offsets, capacity and output length
 * count uint8_t indices. Only tri_count and max_tris count triangles.
 * Failure clears scalar results and any output prefix written by the call. */
bool zmsh_build_meshlets(const struct zmsh_vec3 *positions, uint32_t vert_count,
    const uint32_t *indices, uint32_t index_count, uint32_t max_verts, uint32_t max_tris,
    struct zmsh_meshlet *out_meshlets, uint32_t meshlet_cap,
    uint32_t *out_vert_indices, uint32_t vert_idx_cap,
    uint8_t *out_local_tris, uint32_t local_tri_cap,
    uint32_t *out_meshlet_count, uint32_t *out_vert_idx_count, uint32_t *out_local_tri_count);

bool zmsh_cull_meshlet(const struct zmsh_meshlet *m, const struct zmsh_frustum *frustum,
    struct zmsh_vec3 camera_pos, bool *out_visible);

bool zmsh_select_lod_cut(const struct zmsh_meshlet *meshlets, uint32_t count,
    struct zmsh_vec3 camera_pos, float proj_scale, float max_pixel_error,
    const struct zmsh_frustum *frustum, struct zmsh_indirect_cmd *out_cmds,
    uint32_t cmd_cap, uint32_t *out_cmd_count);

/* ---- Bounds and backface cone culling ---- */

/* One meshlet as a view over caller buffers: id_count global vertex IDs and
 * tri_count triples of local indices into them. */
struct zml_cluster_view {
    const struct zmsh_vec3 *positions;
    uint32_t vert_count;
    const uint32_t *vert_ids;
    uint32_t id_count;
    const uint8_t *local_tris;
    uint32_t tri_count;
};

/* axis has unit length. cutoff is the sine of the normal spread plus a
 * rounding margin; 1 disables culling. Front faces are counter-clockwise. */
struct zml_cone { float apex[3], axis[3], cutoff; };
struct zml_bounds { float center[3], radius; struct zml_cone cone; };

/* Smallest enclosing sphere and narrowest normal cone, up to float rounding.
 * The sphere always contains every vertex. A zero-area or sliver triangle
 * disables the cone. Failure leaves *out zeroed. */
bool zml_compute_bounds(const struct zml_cluster_view *view, struct zml_bounds *out);

/* False only when every triangle faces away from the camera. Mirrors a shader:
 * two three-term dot products (four multiply-adds after the first products),
 * three more multiplies, no square root or division. Out-of-range values and
 * NaN keep the meshlet visible. */
bool zml_cone_visible(const struct zml_cone *cone, struct zmsh_vec3 camera);

/* ---- Quantized vertex compression ---- */

/* 28-byte descriptor. A position decodes as origin + step * q with 12-bit q. */
struct zml_packed_meshlet {
    float origin[3], step[3];
    uint16_t vert_count, tri_count;
};

/* One vertex word, low bits first: x:12 y:12 z:12 normal_u:14 normal_v:14. */
size_t zml_packed_bytes(uint32_t vert_count, uint32_t tri_count);

/* Octahedral map with 14 bits per component, in the low 28 bits. Zero or
 * non-finite input encodes +Z. Decode returns a unit vector. */
uint32_t zml_oct_encode(struct zmsh_vec3 normal);
struct zmsh_vec3 zml_oct_decode(uint32_t code);

/* normals is indexed like view->positions. out_verts holds vert_cap words and
 * out_tris tri_cap bytes of local indices. Failure writes only a zero *out. */
bool zml_pack_meshlet(const struct zml_cluster_view *view, const struct zmsh_vec3 *normals,
    struct zml_packed_meshlet *out, uint64_t *out_verts, uint32_t vert_cap,
    uint8_t *out_tris, uint32_t tri_cap);

/* A descriptor with a non-finite frame, a negative step or a range that leaves
 * float32 is refused by pack and unpack, before any output is written.
 * Either output may be null; a supplied one holds cap entries. */
bool zml_unpack_meshlet(const struct zml_packed_meshlet *m, const uint64_t *verts,
    struct zmsh_vec3 *out_positions, struct zmsh_vec3 *out_normals, uint32_t cap);

/* ---- Quadric simplification and level chain ---- */

#define ZML_MAX_LOD_LEVELS 8u

/* max_qem_error is the square root of the largest accepted quadric cost, in
 * position units. Boundary constraint planes are weighted, so it overstates
 * the distance for collapses that bend an open border. */
struct zml_simplify_result { uint32_t index_count; float max_qem_error; };
struct zml_lod_level { uint32_t first_index, index_count; float error; };

/* Bytes of caller scratch, aligned for double. Zero for unsupported sizes. */
size_t zml_simplify_scratch_size(uint32_t vert_count, uint32_t index_count);

/* Lowest-cost half-edge collapses until at most target_tris remain. Surviving
 * vertices keep their positions, so levels share one vertex buffer, and the
 * surviving triangles keep their order. A manifold collapse can overshoot the
 * target by one triangle; when no safe collapse remains the result stays above
 * it. Triangles with repeated indices or a cross-product norm at most 1e-12
 * (absolute, in position units squared) are dropped first, whatever the target.
 * out_cap must be at least index_count. */
bool zml_simplify(const struct zmsh_vec3 *positions, uint32_t vert_count,
    const uint32_t *indices, uint32_t index_count, uint32_t target_tris,
    void *scratch, size_t scratch_size, uint32_t *out_indices, uint32_t out_cap,
    struct zml_simplify_result *out);

/* Discrete whole-mesh chain: level 0 is the input and each later level halves
 * the triangle target, with nondecreasing error. Stops early when a level no
 * longer shrinks. out_cap must be at least level_count * index_count. This is
 * not a per-cluster hierarchy: draw one level per object. */
bool zml_build_lod_chain(const struct zmsh_vec3 *positions, uint32_t vert_count,
    const uint32_t *indices, uint32_t index_count, uint32_t level_count,
    void *scratch, size_t scratch_size, uint32_t *out_indices, uint32_t out_cap,
    struct zml_lod_level *out_levels, uint32_t *out_level_count);

#endif
