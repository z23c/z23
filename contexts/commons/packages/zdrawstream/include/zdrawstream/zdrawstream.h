/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZDRAWSTREAM_H
#define ZDRAWSTREAM_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define ZDS_DEPTH_MAX UINT32_C(0x0fffffff)

typedef uint64_t zds_key;

typedef struct {
    uint32_t render_pass, layer, blend_mode, pso_id, material_id, depth_key;
} zds_key_fields;

typedef struct {
    zds_key key;
    uint32_t geometry_id; /* Shared vertex/index bindings and index format. */
    uint32_t mesh_id;
    uint32_t index_count, first_index;
    int32_t vertex_offset;
    uint32_t instance_id; /* Index into caller-owned instance data. */
} zds_draw_item;

typedef struct {
    const zds_draw_item *items;
    size_t count;
} zds_stream;

typedef struct {
    uint32_t index_count, instance_count, first_index;
    int32_t vertex_offset;
    uint32_t first_instance;
} zds_draw_indexed_indirect;

static_assert(sizeof(zds_draw_indexed_indirect) == 20);
static_assert(offsetof(zds_draw_indexed_indirect, index_count) == 0);
static_assert(offsetof(zds_draw_indexed_indirect, instance_count) == 4);
static_assert(offsetof(zds_draw_indexed_indirect, first_index) == 8);
static_assert(offsetof(zds_draw_indexed_indirect, vertex_offset) == 12);
static_assert(offsetof(zds_draw_indexed_indirect, first_instance) == 16);

typedef struct {
    uint32_t first_draw, draw_count;
    uint32_t render_pass, layer, blend_mode, pso_id, material_id, geometry_id;
} zds_batch;

typedef struct {
    zds_draw_indexed_indirect *draws;
    size_t draw_capacity;
    uint32_t *instance_ids;
    size_t instance_capacity;
    zds_batch *batches;
    size_t batch_capacity;
} zds_output;

typedef struct {
    size_t pso_switches_before, pso_switches_after;
    size_t draw_calls_before, indirect_draws_after, merged_instances;
    size_t batch_count, instance_count;
} zds_result;

/* Encode finite normalized depth as near=0, far=ZDS_DEPTH_MAX. */
bool zds_encode_depth(float depth, bool reversed_z, uint32_t *encoded);
bool zds_pack_key(zds_key_fields fields, zds_key *key);
zds_key_fields zds_decode_key(zds_key key);

/* Compare these ranks in ascending order. Blend mode 0 is opaque. */
uint64_t zds_sort_rank(zds_key key);

/* Writable spans are disjoint from each other and all input/metadata spans.
 * Each pointer covers its declared extent. Empty arrays may be null.
 * Rejected calls leave outputs unchanged, except compile's work and scratch.
 * Sort only needs scratch when count > 1. */
bool zds_sort(zds_draw_item *items, size_t count,
              zds_draw_item *scratch, size_t scratch_capacity);
bool zds_merge_streams(const zds_stream *streams, size_t stream_count,
                       zds_draw_item *items, size_t item_capacity, size_t *count);

/* Sorted items consume one instance ID each. Draw and batch capacity may
 * match the compacted sizes. An input count above UINT32_MAX is rejected. */
bool zds_compact(const zds_draw_item *items, size_t count,
                 const zds_output *output, zds_result *result);
bool zds_compile(const zds_stream *streams, size_t stream_count,
                 zds_draw_item *work, size_t work_capacity,
                 zds_draw_item *scratch, size_t scratch_capacity,
                 const zds_output *output, zds_result *result);

#endif
