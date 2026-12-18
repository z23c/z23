/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZMESHOPT_H
#define ZMESHOPT_H

#include <stddef.h>
#include <stdint.h>

enum {
    ZMESHOPT_OK = 0,
    ZMESHOPT_ERR_NULL = 1,
    ZMESHOPT_ERR_RANGE = 2,
    ZMESHOPT_ERR_COUNT = 3,
    ZMESHOPT_ERR_CAPACITY = 4,
    ZMESHOPT_ERR_ALIAS = 5,
    ZMESHOPT_ERR_CACHE = 6
};

enum {
    ZMESHOPT_CACHE_FIFO = 1,
    ZMESHOPT_CACHE_LRU = 2,
    ZMESHOPT_CACHE_MAX = 64,
    ZMESHOPT_MODEL_CACHE = 32
};

struct zmeshopt_vec3 {
    float x, y, z;
};

/* Ratios are thousandths: acmr_milli is misses per triangle,
 * atvr_milli is misses per distinct referenced vertex. */
struct zmeshopt_cache_stats {
    uint32_t cache_size;
    uint32_t policy;
    uint32_t triangles;
    uint32_t references;
    uint32_t misses;
    uint32_t unique_vertices;
    uint32_t acmr_milli;
    uint32_t atvr_milli;
};

/* seen is vertex_count scratch bytes and is overwritten on success.
 * cache_size is 1..ZMESHOPT_CACHE_MAX. The mode is FIFO or LRU. */
int zmeshopt_cache_analyze(const uint32_t *indices, uint32_t index_count,
                           uint32_t vertex_count, uint32_t cache_size,
                           uint32_t policy, uint8_t *seen,
                           struct zmeshopt_cache_stats *out);

/* Caller-owned reorder workspace, in elements:
 * offset: vertex_count + 1
 * adj: index_count
 * live and cpos: vertex_count
 * score and emitted: index_count / 3
 * Every range must be distinct from the index buffers and from each other.
 */
struct zmeshopt_reorder_scratch {
    uint32_t *offset;
    uint32_t *adj;
    uint32_t *live;
    int32_t *score;
    uint8_t *emitted;
    int16_t *cpos;
};

/* Greedy linear-speed reorder on a 32-entry LRU model.
 * Each output triangle keeps the input corner order. */
int zmeshopt_reorder(const uint32_t *indices, uint32_t index_count,
                     uint32_t vertex_count,
                     struct zmeshopt_reorder_scratch *scratch,
                     uint32_t *out_indices);

/* First-reference vertex order. old_to_new holds vertex_count entries
 * (missing vertices stay UINT32_MAX). new_to_old holds new_cap source ids.
 * out_indices is the index buffer rewritten in the same order. */
int zmeshopt_fetch_remap(const uint32_t *indices, uint32_t index_count,
                         uint32_t vertex_count, uint32_t *old_to_new,
                         uint32_t *new_to_old, uint32_t new_cap,
                         uint32_t *out_indices, uint32_t *out_unique);

int zmeshopt_gather_vec3(const struct zmeshopt_vec3 *src, uint32_t src_count,
                         const uint32_t *new_to_old, uint32_t unique,
                         struct zmeshopt_vec3 *dst);

/* Exact coordinate weld. remap[i] is the lowest index with identical
 * binary32 coordinates. Triangles that collapse below three distinct
 * ids are omitted. out_cap counts index slots. */
int zmeshopt_weld(const struct zmeshopt_vec3 *positions, uint32_t vertex_count,
                  const uint32_t *indices, uint32_t index_count,
                  uint32_t *remap, uint32_t *out_indices, uint32_t out_cap,
                  uint32_t *out_index_count);

#endif
