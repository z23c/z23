/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZGM_INTERNAL_H
#define ZGM_INTERNAL_H

#include <zgpumem/zgpumem.h>

enum { ZGM_SPARE, ZGM_HOLE, ZGM_LIVE, ZGM_DEFERRED, ZGM_MOVING, ZGM_RESERVED };

typedef struct { unsigned row, col; } zgm_bin;
typedef struct { uint32_t hole; uint64_t offset; } zgm_fit;

static inline zgm_node *zgm_at(const zgm_pool *pool, uint32_t slot)
{
    return &pool->nodes[slot - 1];
}

static inline zgm_block *zgm_slab(const zgm_pool *pool, uint32_t block)
{
    return &pool->blocks[block - 1];
}

static inline bool zgm_active_block(const zgm_pool *pool, uint32_t block)
{
    return block && block <= pool->block_count && zgm_slab(pool, block)->size;
}

static inline uint64_t zgm_end(const zgm_node *node)
{
    return node->offset + node->size;
}

static inline bool zgm_conflict(const zgm_node *left, const zgm_node *right, uint64_t page)
{
    return left->layout != right->layout && (zgm_end(left) - 1) / page == right->offset / page;
}

zgm_bin zgm_bin_of(uint64_t size);
uint32_t zgm_take_node(zgm_pool *pool);
void zgm_put_node(zgm_pool *pool, uint32_t slot);
void zgm_insert_hole(zgm_pool *pool, uint32_t slot);
void zgm_unlink_hole(zgm_pool *pool, uint32_t slot);
void zgm_release_span(zgm_pool *pool, uint32_t slot);
void zgm_relink(zgm_pool *pool, uint32_t slot);
zgm_fit zgm_find_span(const zgm_pool *pool, uint32_t block, const zgm_request *request,
                     uint64_t before);
uint32_t zgm_take_span(zgm_pool *pool, zgm_fit fit, const zgm_request *request, unsigned state);
uint32_t zgm_handle_slot(const zgm_pool *pool, zgm_handle handle);
bool zgm_usage_valid(enum zgm_usage usage);

#endif
