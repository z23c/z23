/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZGPUMEM_H
#define ZGPUMEM_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum { ZGM_MAX_TYPES = 32, ZGM_TLSF_ROWS = 64, ZGM_TLSF_COLS = 8 };

enum zgm_property {
    ZGM_DEVICE_LOCAL = 1, ZGM_HOST_VISIBLE = 2, ZGM_HOST_CACHED = 4
};

enum zgm_usage { ZGM_GPU_ONLY, ZGM_UPLOAD, ZGM_READBACK };
enum zgm_layout { ZGM_LINEAR, ZGM_NONLINEAR };

typedef struct { uint32_t slot; uint64_t serial; } zgm_handle;
typedef struct { uint64_t budget, committed; } zgm_heap;
typedef struct { uint32_t heap, properties; } zgm_memory_type;

typedef struct {
    uint64_t size, alignment;
    uint32_t type_mask;
    enum zgm_usage usage;
    enum zgm_layout layout;
    bool movable;
} zgm_request;

typedef struct {
    uint32_t block;
    uint64_t offset, size;
} zgm_location;

typedef struct {
    zgm_handle alloc_id;
    uint32_t src_block, dst_block;
    uint64_t src_offset, dst_offset, size, ticket;
} zgm_move_cmd;

typedef struct {
    uint64_t block_bytes, free_bytes, largest_free, reserved_bytes;
    uint32_t outstanding, deferred, moves;
    double fragmentation;
} zgm_stats;

/* Storage layout is public so callers can allocate arrays. Manage only through the API. */
typedef struct {
    uint64_t offset, size, alignment, serial, fence, ticket;
    uint32_t block, prev, next, link_prev, link_next, peer;
    unsigned state;
    enum zgm_layout layout;
    bool movable;
} zgm_node;

typedef struct {
    uint64_t size, rows;
    uint32_t type, first;
    uint8_t cols[ZGM_TLSF_ROWS];
    uint32_t bins[ZGM_TLSF_ROWS][ZGM_TLSF_COLS];
} zgm_block;

typedef struct {
    zgm_node *nodes;
    zgm_block *blocks;
    zgm_heap *heaps;
    const zgm_memory_type *types;
    uint32_t node_count, block_count, heap_count, type_count;
    uint32_t spare, deferred, cursor;
    uint64_t granularity, committed, completed, serial;
    bool unified;
} zgm_pool;

/* All operations require external synchronization. Type indices map directly to mask bits. */
bool zgm_init(zgm_pool *pool, zgm_node *nodes, uint32_t node_count,
              zgm_block *blocks, uint32_t block_count, zgm_heap *heaps,
              uint32_t heap_count, const zgm_memory_type *types, uint32_t type_count,
              uint64_t granularity, bool unified);

/* Block identifiers and allocation slots are one-based. Type and heap indices are zero-based. */
uint32_t zgm_add_block(zgm_pool *pool, uint32_t type, uint64_t size);
bool zgm_remove_block(zgm_pool *pool, uint32_t block);
bool zgm_set_budget(zgm_pool *pool, uint32_t heap, uint64_t budget);
bool zgm_select_type(const zgm_pool *pool, uint32_t type_mask, enum zgm_usage usage,
                     uint64_t new_block_bytes, uint32_t *type);

bool zgm_allocate(zgm_pool *pool, const zgm_request *request, zgm_handle *handle);
bool zgm_allocate_in_block(zgm_pool *pool, uint32_t block, const zgm_request *request,
                           zgm_handle *handle);
bool zgm_locate(const zgm_pool *pool, zgm_handle handle, zgm_location *location);
bool zgm_free(zgm_pool *pool, zgm_handle handle);
bool zgm_free_deferred(zgm_pool *pool, zgm_handle handle, uint64_t retire_frame);
bool zgm_advance_frame(zgm_pool *pool, uint64_t completed_frame);

/* Reservations protect both ranges until finish. Scan and byte limits apply per call. */
size_t zgm_plan_moves(zgm_pool *pool, uint64_t byte_budget, uint32_t scan_limit,
                      zgm_move_cmd *moves, size_t capacity);
bool zgm_finish_move(zgm_pool *pool, const zgm_move_cmd *move, bool commit);

/* Block zero measures the pool. Outstanding includes deferred and moving sources. */
bool zgm_measure(const zgm_pool *pool, uint32_t block, zgm_stats *stats);
bool zgm_verify_integrity(const zgm_pool *pool);

#endif
