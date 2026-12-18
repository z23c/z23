/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZVISDRAW_H
#define ZVISDRAW_H

#include <zcmdbuf/zcmdbuf.h>
#include <zmeshlet/zmeshlet.h>
#include <zrender/zrender.h>
#include <zvirtualmesh/zvirtualmesh.h>

typedef struct zvisdraw_view {
    float vp[16];
    zrender_frustum frustum;
    struct zmsh_vec3 eye;
} zvisdraw_view;

/* Column-major VP with forward NDC depth in [-1,1]. For reverse-Z, build
 * the pyramid with zrender_hiz_build(..., true, ...) and near depth at 1. */
bool zvisdraw_view_init(zvisdraw_view *out, const float vp[16], struct zmsh_vec3 eye);

typedef struct zvisdraw_candidate {
    zrender_candidate draw;
    uint32_t batch;
    const struct zmsh_meshlet *meshlet; /* Optional world-space bounding sphere. */
} zvisdraw_candidate;

typedef struct zvisdraw_visibility {
    bool outside, deferred, visible;
} zvisdraw_visibility;

/* Phase one. Use candidates with conservative world-space AABBs and, when
 * supplied, conservative meshlet spheres. A previous pyramid built at the
 * current VP can defer draws as a scheduling hint. Use no pyramid when it is
 * unavailable (all frustum survivors are deferred). Non-deferred survivors
 * can seed the current depth pass. */
bool zvisdraw_classify(const zvisdraw_view *view, const zrender_hiz *previous,
                       const zvisdraw_candidate *input, uint32_t count,
                       zvisdraw_visibility *visibility);

typedef struct zvisdraw_batch {
    uint32_t pipeline, material;
    uint32_t first, count; /* Output range in records. */
} zvisdraw_batch;

typedef struct zvisdraw_stats {
    uint32_t total, frustum_culled, occluded, emitted, draw_calls;
    uint32_t deferred, recovered;
    double reduction; /* Fraction of input records removed by culling. */
    double draw_call_reduction; /* Fraction saved versus one call per input. */
} zvisdraw_stats;

/* Phase two. Use the same view and candidate sequence as phase one. Resolve
 * every frustum survivor against current opaque depth (NULL keeps them all).
 * A candidate's batch is its slot in the caller's batch table, which is
 * ordered by ascending unique (pipeline, material). Output preserves input
 * order within each range. Buffers must be distinct. Insufficient capacity
 * leaves the draw buffer untouched. Visibility and ranges are scratch on
 * failure, and stats are zero. */
bool zvisdraw_compact(const zvisdraw_view *view, const zrender_hiz *current,
                      const zvisdraw_candidate *input, uint32_t count,
                      zvisdraw_visibility *visibility, zvisdraw_batch *batches,
                      uint32_t batch_count, zrender_indirect_cmd *draws,
                      uint32_t capacity, zvisdraw_stats *stats);

/* Pick the coarsest level within the pixel budget at nearest sphere distance.
 * Levels are finest first, with an exact first level and monotonic errors.
 * Apply the selected index range to the draw before compaction. */
bool zvisdraw_meshlet_lod(uint32_t *level, const zvisdraw_view *view,
                         const struct zmsh_meshlet *meshlet,
                         const struct zml_lod_level *levels, uint32_t count,
                         float scale, float tolerance);

/* Select a group cut by screen-space error and filter clusters against the
 * view frustum. Use the returned cluster indices to select draw/AABB inputs. */
bool zvisdraw_cluster_cut(zvm_cut *cut, const zvisdraw_view *view,
                          const zvm_hierarchy *mesh, float scale, float tolerance);

/* Emit nonempty batches into an active pass with an index buffer already
 * bound. Material IDs are descriptor IDs at material_set. The dense record
 * buffer begins at offset bytes. On failure the encoder's committed stream
 * and state are preserved. */
zcmdbuf_result zvisdraw_emit(zcmdbuf_encoder *encoder, const zvisdraw_batch *batches,
                             uint32_t batch_count, uint32_t material_set,
                             uint32_t buffer_size, uint32_t offset);

/* Vulkan GLSL 450, three dispatches. See README for binding and barrier rules. */
const char *zvisdraw_pages_glsl(void);
#endif
