/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zgm_internal.h"

static bool valid_type(const zgm_memory_type *type, uint32_t heaps)
{
    unsigned properties = ZGM_DEVICE_LOCAL | ZGM_HOST_VISIBLE | ZGM_HOST_CACHED;
    return type->heap < heaps && !(type->properties & ~properties) &&
           (!(type->properties & ZGM_HOST_CACHED) || (type->properties & ZGM_HOST_VISIBLE));
}

static void reset_storage(zgm_pool *pool)
{
    for (uint32_t i = pool->node_count; i; --i)
        zgm_put_node(pool, i);
    for (uint32_t i = 0; i < pool->block_count; ++i)
        pool->blocks[i] = (zgm_block){0};
    for (uint32_t i = 0; i < pool->heap_count; ++i)
        pool->heaps[i].committed = 0;
}

bool zgm_init(zgm_pool *pool, zgm_node *nodes, uint32_t node_count,
              zgm_block *blocks, uint32_t block_count, zgm_heap *heaps,
              uint32_t heap_count, const zgm_memory_type *types, uint32_t type_count,
              uint64_t granularity, bool unified)
{
    if (!pool || !nodes || !node_count || !blocks || !block_count ||
        !heaps || !heap_count || !types || !type_count || type_count > ZGM_MAX_TYPES ||
        !granularity)
        return false;
    for (uint32_t i = 0; i < type_count; ++i) {
        if (!valid_type(&types[i], heap_count))
            return false;
    }
    *pool = (zgm_pool){
        .nodes = nodes, .blocks = blocks, .heaps = heaps, .types = types,
        .node_count = node_count, .block_count = block_count, .heap_count = heap_count,
        .type_count = type_count, .granularity = granularity, .unified = unified
    };
    reset_storage(pool);
    return true;
}

static bool can_commit(const zgm_pool *pool, const zgm_heap *heap, uint64_t bytes)
{
    return bytes <= heap->budget - heap->committed && bytes <= UINT64_MAX - pool->committed;
}

uint32_t zgm_add_block(zgm_pool *pool, uint32_t type, uint64_t size)
{
    if (!size || type >= pool->type_count || !pool->spare)
        return 0;
    zgm_heap *heap = &pool->heaps[pool->types[type].heap];
    if (!can_commit(pool, heap, size))
        return 0;
    for (uint32_t i = 0; i < pool->block_count; ++i) {
        if (pool->blocks[i].size)
            continue;
        uint32_t slot = zgm_take_node(pool);
        pool->blocks[i] = (zgm_block){ .size = size, .type = type, .first = slot };
        *zgm_at(pool, slot) = (zgm_node){ .size = size, .block = i + 1 };
        zgm_insert_hole(pool, slot);
        heap->committed += size;
        pool->committed += size;
        return i + 1;
    }
    return 0;
}

bool zgm_remove_block(zgm_pool *pool, uint32_t block)
{
    if (!zgm_active_block(pool, block))
        return false;
    zgm_block *slab = zgm_slab(pool, block);
    if (zgm_at(pool, slab->first)->state != ZGM_HOLE ||
        zgm_at(pool, slab->first)->size != slab->size)
        return false;
    pool->heaps[pool->types[slab->type].heap].committed -= slab->size;
    pool->committed -= slab->size;
    zgm_put_node(pool, slab->first);
    *slab = (zgm_block){0};
    return true;
}

bool zgm_set_budget(zgm_pool *pool, uint32_t heap, uint64_t budget)
{
    if (heap >= pool->heap_count || budget < pool->heaps[heap].committed)
        return false;
    pool->heaps[heap].budget = budget;
    return true;
}

bool zgm_usage_valid(enum zgm_usage usage)
{
    return usage == ZGM_GPU_ONLY || usage == ZGM_UPLOAD || usage == ZGM_READBACK;
}

static unsigned preference(const zgm_pool *pool, uint32_t type, enum zgm_usage usage)
{
    uint32_t properties = pool->types[type].properties;
    bool local = (properties & ZGM_DEVICE_LOCAL) != 0;
    bool visible = (properties & ZGM_HOST_VISIBLE) != 0;
    bool cached = (properties & ZGM_HOST_CACHED) != 0;
    switch (usage) {
    case ZGM_GPU_ONLY:
        return local ? 1u + (visible == pool->unified) : 0u;
    case ZGM_UPLOAD:
        return visible ? 1u + 2u * local + !cached : 0u;
    case ZGM_READBACK:
        return visible && cached ? 1u + (local == pool->unified) : 0u;
    }
    return 0;
}

bool zgm_select_type(const zgm_pool *pool, uint32_t type_mask, enum zgm_usage usage,
                     uint64_t new_block_bytes, uint32_t *type)
{
    if (!type || !zgm_usage_valid(usage))
        return false;
    unsigned best_rank = 0;
    uint64_t best_room = 0;
    for (uint32_t i = 0; i < pool->type_count; ++i) {
        if (!(type_mask & (UINT32_C(1) << i)))
            continue;
        const zgm_heap *heap = &pool->heaps[pool->types[i].heap];
        unsigned rank = preference(pool, i, usage);
        uint64_t room = heap->budget - heap->committed;
        if (!rank || !can_commit(pool, heap, new_block_bytes))
            continue;
        if (rank > best_rank || (rank == best_rank && room > best_room)) {
            best_rank = rank;
            best_room = room;
            *type = i;
        }
    }
    return best_rank != 0;
}

static bool valid_request(const zgm_request *request, const zgm_handle *handle)
{
    return request && handle && request->size && request->alignment &&
           zgm_usage_valid(request->usage) &&
           (request->layout == ZGM_LINEAR || request->layout == ZGM_NONLINEAR);
}

bool zgm_allocate_in_block(zgm_pool *pool, uint32_t block, const zgm_request *request,
                           zgm_handle *handle)
{
    if (!valid_request(request, handle) || !zgm_active_block(pool, block) ||
        pool->serial == UINT64_MAX)
        return false;
    uint32_t type = zgm_slab(pool, block)->type;
    if (!(request->type_mask & (UINT32_C(1) << type)) || !preference(pool, type, request->usage))
        return false;
    zgm_fit fit = zgm_find_span(pool, block, request, UINT64_MAX);
    if (!fit.hole)
        return false;
    uint32_t slot = zgm_take_span(pool, fit, request, ZGM_LIVE);
    zgm_at(pool, slot)->serial = ++pool->serial;
    *handle = (zgm_handle){ slot, pool->serial };
    return true;
}

bool zgm_allocate(zgm_pool *pool, const zgm_request *request, zgm_handle *handle)
{
    if (!valid_request(request, handle) || pool->serial == UINT64_MAX)
        return false;
    uint32_t remaining = request->type_mask;
    uint32_t type;
    while (zgm_select_type(pool, remaining, request->usage, 0, &type)) {
        for (uint32_t i = 0; i < pool->block_count; ++i) {
            if (pool->blocks[i].size && pool->blocks[i].type == type &&
                zgm_allocate_in_block(pool, i + 1, request, handle))
                return true;
        }
        remaining &= ~(UINT32_C(1) << type);
    }
    return false;
}

uint32_t zgm_handle_slot(const zgm_pool *pool, zgm_handle handle)
{
    if (!handle.slot || handle.slot > pool->node_count || !handle.serial)
        return 0;
    const zgm_node *node = zgm_at(pool, handle.slot);
    if (node->serial != handle.serial ||
        (node->state != ZGM_LIVE && node->state != ZGM_MOVING && node->state != ZGM_DEFERRED))
        return 0;
    return handle.slot;
}

bool zgm_locate(const zgm_pool *pool, zgm_handle handle, zgm_location *location)
{
    uint32_t slot = zgm_handle_slot(pool, handle);
    if (!slot || !location)
        return false;
    const zgm_node *node = zgm_at(pool, slot);
    *location = (zgm_location){ node->block, node->offset, node->size };
    return true;
}

bool zgm_free(zgm_pool *pool, zgm_handle handle)
{
    uint32_t slot = zgm_handle_slot(pool, handle);
    if (!slot || zgm_at(pool, slot)->state != ZGM_LIVE)
        return false;
    zgm_release_span(pool, slot);
    return true;
}

bool zgm_free_deferred(zgm_pool *pool, zgm_handle handle, uint64_t retire_frame)
{
    uint32_t slot = zgm_handle_slot(pool, handle);
    if (!slot || zgm_at(pool, slot)->state != ZGM_LIVE)
        return false;
    if (retire_frame <= pool->completed) {
        zgm_release_span(pool, slot);
        return true;
    }
    uint32_t *link = &pool->deferred;
    while (*link && zgm_at(pool, *link)->fence <= retire_frame)
        link = &zgm_at(pool, *link)->link_next;
    zgm_node *node = zgm_at(pool, slot);
    node->state = ZGM_DEFERRED;
    node->fence = retire_frame;
    node->link_next = *link;
    *link = slot;
    return true;
}

bool zgm_advance_frame(zgm_pool *pool, uint64_t completed_frame)
{
    if (completed_frame < pool->completed)
        return false;
    pool->completed = completed_frame;
    while (pool->deferred) {
        uint32_t slot = pool->deferred;
        zgm_node *node = zgm_at(pool, slot);
        if (node->fence > completed_frame)
            break;
        pool->deferred = node->link_next;
        zgm_release_span(pool, slot);
    }
    return true;
}
