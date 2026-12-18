/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZMESHCOOK_H
#define ZMESHCOOK_H

#include "zgeomstream/zgeomstream.h"
#include "zmeshlet/zmeshlet.h"
#include "zsimplify/zsimplify.h"
#include "zvirtualmesh/zvirtualmesh.h"

#define ZMC_MAX_TRIANGLES 8192u
#define ZMC_MAX_VERTICES (3u * ZMC_MAX_TRIANGLES)
#define ZMC_MAX_LEVELS 16u
#define ZMC_MAX_CHILDREN 4u
#define ZMC_REDUCE_TRIANGLES 768u
#define ZMC_NONE UINT32_MAX
#define ZMC_DIGEST_BYTES 32u
#define ZMC_MIN_PAGE_BYTES 1776u

struct zmc_mesh {
    const struct zmsh_vec3 *positions;
    const uint32_t *indices;
    uint32_t vertex_count, triangle_count;
    const uint8_t *locked_vertices; /* optional mask, one byte per input vertex */
};

struct zmc_cluster {
    struct zml_bounds bounds;
    uint32_t group, vertex_count, triangle_count;
    uint64_t exact; /* position override mask for vertices shared across seams */
    uint32_t vertex_id[ZMESHLET_MAX_VERTS];
    struct zmsh_vec3 position[ZMESHLET_MAX_VERTS], normal[ZMESHLET_MAX_VERTS];
    uint8_t triangle[3 * ZMESHLET_MAX_TRIS];
};

/* A group's clusters replace all its children's clusters together. Its
 * sphere encloses both representations. Children precede their parent. */
struct zmc_group {
    zsim_cluster bounds;
    double reduction_error;
    uint32_t first_cluster, cluster_count, triangle_count, level;
    uint32_t parent, child_count, child[ZMC_MAX_CHILDREN];
};

struct zmc_hierarchy {
    struct zmc_cluster *clusters;
    struct zmc_group *groups;
    uint32_t cluster_capacity, group_capacity;
    uint32_t cluster_count, group_count, root_count, level_count;
};

/* Typed scratch for one chunk. Members have no persistent meaning. */
struct zmc_edge { uint32_t key, owner, next; };
struct zmc_batch { uint32_t member[ZMC_MAX_CHILDREN], count, triangles; };
struct zmc_scratch {
    struct zmsh_vec3 positions[ZMC_MAX_VERTICES], normals[ZMC_MAX_VERTICES];
    union {
        double normal_sum[ZMC_MAX_VERTICES][3];
        struct zvm_bvh_node built_nodes[ZMC_MAX_TRIANGLES];
    };
    uint32_t ordered[ZMC_MAX_VERTICES], packed_ids[ZMC_MAX_VERTICES];
    uint8_t packed_triangles[ZMC_MAX_VERTICES];
    struct zmsh_meshlet meshlets[ZMC_MAX_TRIANGLES];
    uint32_t offsets[ZMC_MAX_VERTICES + 1], adjacency[ZMC_MAX_VERTICES];
    uint32_t live[ZMC_MAX_VERTICES], remap[ZMC_MAX_VERTICES], owner[ZMC_MAX_VERTICES];
    uint32_t vertex_cluster[ZMC_MAX_VERTICES], vertex_slot[ZMC_MAX_VERTICES];
    int16_t cache_position[ZMC_MAX_VERTICES];
    int32_t scores[ZMC_MAX_TRIANGLES];
    uint8_t emitted[ZMC_MAX_TRIANGLES];
    struct zmc_edge edges[ZMC_MAX_VERTICES], sorted[ZMC_MAX_VERTICES];
    uint32_t edge_head[ZMC_MAX_TRIANGLES], weight[ZMC_MAX_TRIANGLES];
    uint32_t active[ZMC_MAX_TRIANGLES], next[ZMC_MAX_TRIANGLES], batch_id[ZMC_MAX_TRIANGLES];
    struct zmc_batch batches[ZMC_MAX_TRIANGLES];
    struct zmsh_vec3 reduced_positions[3 * ZMC_REDUCE_TRIANGLES];
    uint32_t reduced_indices[3 * ZMC_REDUCE_TRIANGLES];
    zsim_point points[3 * ZMC_REDUCE_TRIANGLES];
    zsim_face faces[ZMC_REDUCE_TRIANGLES];
    zsim_work work[3 * ZMC_REDUCE_TRIANGLES];
    uint32_t global_id[3 * ZMC_REDUCE_TRIANGLES];
    uint8_t locked[3 * ZMC_REDUCE_TRIANGLES];
};

/* Cook one chunk of consistently wound, indexed, edge-manifold triangles.
 * Input, output arrays and scratch must be distinct. Share identical source
 * positions along tile borders. Open edges and explicit locks survive every
 * reduction. Disconnected or irreducible regions can leave multiple roots.
 * On failure all output counts are zero. */
bool zmc_cook_hierarchy(const struct zmc_mesh *mesh, struct zmc_scratch *scratch,
                       struct zmc_hierarchy *out);

/* Whole-group cut, without visibility culling. Use a zvm_view with planes=0.
 * A virtual parent of each root always refines. Failure clears *count. */
bool zmc_select_cut(const struct zmc_hierarchy *mesh, const zvm_view *view,
                    uint32_t *clusters, size_t capacity, size_t *count);

struct zmc_page {
    uint32_t id, group, first_cluster, cluster_count, bytes;
    uint8_t digest[ZMC_DIGEST_BYTES];
};

typedef bool (*zmc_page_sink)(void *context, const struct zmc_page *page,
                              const uint8_t *bytes);

/* Emit root groups before their descendants, one group per page run. Page
 * IDs are consecutive starting at first_page_id, which must be nonzero.
 * The sink consumes or copies one page before returning. Failure can leave
 * pages already delivered to the sink. Only the used bytes are emitted. */
bool zmc_pack_pages(const struct zmc_hierarchy *mesh, uint32_t first_page_id,
                    uint8_t *buffer, size_t budget, zmc_page_sink sink, void *context);

/* On success decoded clusters occupy out[0..page->cluster_count). Geometry
 * is local to the page; vertex IDs and culling cones are cooking metadata.
 * On failure *page is zeroed. The output prefix may have been written. */
bool zmc_unpack_page(const uint8_t *bytes, size_t size, struct zmc_page *page,
                     struct zmc_cluster *out, size_t capacity);

/* Fill one stream descriptor. parent_id is the caller's prerequisite page,
 * or ZGS_NO_PARENT. Install every root page as pinned. Use group cuts to
 * activate all peers, since page residency alone does not choose geometry. */
bool zmc_stream_page(const struct zmc_hierarchy *mesh, const struct zmc_page *page,
                     uint64_t parent_id, struct zgs_page_desc *out);

/* Export one rooted hierarchy and validate it with the paged runtime.
 * Caller supplies clusters, groups, and nodes with the cooked counts, plus
 * old_clusters (runtime order -> cook order). pages maps cook cluster IDs to
 * page IDs. The destination arrays and scratch must be distinct. */
bool zmc_export_paged(const struct zmc_hierarchy *mesh, const uint32_t *pages,
                      struct zmc_scratch *scratch, struct zvm_cluster_desc *clusters,
                      struct zvm_group_desc *groups, struct zvm_bvh_node *nodes,
                      uint32_t *old_clusters, struct zvm_paged_dag *out);

#endif
