/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zrp_internal.h"

#include <string.h>

void zrp_queue_link(struct zrp_pool *pool, uint32_t index)
{
    struct zrp_retire_node *node = &pool->retire_queue[index];
    node->prev = pool->retire_tail;
    node->next = ZRP_NIL;
    if (pool->retire_tail == ZRP_NIL)
        pool->retire_head = index;
    else
        pool->retire_queue[pool->retire_tail].next = index;
    pool->retire_tail = index;
}

void zrp_queue_unlink(struct zrp_pool *pool, uint32_t index)
{
    struct zrp_retire_node *node = &pool->retire_queue[index];
    uint32_t prev = node->prev;
    uint32_t next = node->next;
    if (prev == ZRP_NIL)
        pool->retire_head = next;
    else
        pool->retire_queue[prev].next = next;
    if (next == ZRP_NIL)
        pool->retire_tail = prev;
    else
        pool->retire_queue[next].prev = prev;
    *node = (struct zrp_retire_node){ZRP_NIL, ZRP_NIL};
}

static void hash_unlink(struct zrp_pool *pool, uint32_t index)
{
    struct zrp_slot *slot = &pool->slots[index];
    uint32_t *link = &pool->buckets[zrp_key_bucket(pool, &slot->key)];
    while (*link != ZRP_NIL) {
        if (*link == index) {
            *link = slot->hash_next;
            return;
        }
        link = &pool->slots[*link].hash_next;
    }
}

void zrp_reclaim_slot(struct zrp_pool *pool, uint32_t index)
{
    struct zrp_slot *slot = &pool->slots[index];
    hash_unlink(pool, index);
    zrp_queue_unlink(pool, index);
    pool->cpu_bytes -= slot->cpu_bytes;
    pool->gpu_bytes -= slot->gpu_bytes;
    uint32_t generation = slot->generation < ZRP_GENERATION_MAX
                              ? slot->generation + 1u : 0;
    memset(slot, 0, sizeof *slot);
    slot->generation = generation;
    slot->hash_next = pool->free_head;
    pool->free_head = index;
    pool->eviction_count++;
}

enum zrp_err zrp_reference(struct zrp_pool *pool, uint32_t index, bool dedup)
{
    struct zrp_slot *slot = &pool->slots[index];
    bool resurrect = slot->refcount == 0;
    if (slot->refcount == UINT32_MAX)
        return ZRP_OVERFLOW;
    if (resurrect && pool->resurrection_count == UINT64_MAX)
        return ZRP_OVERFLOW;
    if (dedup && pool->dedup_hits == UINT64_MAX)
        return ZRP_OVERFLOW;
    if (resurrect) {
        zrp_queue_unlink(pool, index);
        slot->state = ZRP_ACTIVE;
        pool->resurrection_count++;
    }
    slot->refcount++;
    if (dedup)
        pool->dedup_hits++;
    return ZRP_OK;
}

enum zrp_err zrp_addref(struct zrp_pool *pool, zrp_handle handle)
{
    uint32_t index;
    enum zrp_err result = zrp_lookup(pool, handle, &index);
    return result == ZRP_OK ? zrp_reference(pool, index, false) : result;
}

enum zrp_err zrp_release(struct zrp_pool *pool, zrp_handle handle)
{
    uint32_t index;
    enum zrp_err result = zrp_lookup(pool, handle, &index);
    if (result != ZRP_OK)
        return result;
    struct zrp_slot *slot = &pool->slots[index];
    if (!slot->refcount)
        return ZRP_UNDERFLOW;
    slot->refcount--;
    if (!slot->refcount) {
        slot->state = ZRP_RETIRED_PENDING;
        slot->retire_frame = pool->current_frame;
        zrp_queue_link(pool, index);
    }
    return ZRP_OK;
}

enum zrp_err zrp_pin(struct zrp_pool *pool, zrp_handle handle)
{
    uint32_t index;
    enum zrp_err result = zrp_lookup(pool, handle, &index);
    if (result == ZRP_OK)
        pool->slots[index].pinned = true;
    return result;
}

enum zrp_err zrp_unpin(struct zrp_pool *pool, zrp_handle handle)
{
    uint32_t index;
    enum zrp_err result = zrp_lookup(pool, handle, &index);
    if (result != ZRP_OK)
        return result;
    if (!pool->slots[index].pinned)
        return ZRP_NOT_PINNED;
    pool->slots[index].pinned = false;
    return ZRP_OK;
}

static void promote_due(struct zrp_pool *pool)
{
    uint32_t index = pool->retire_head;
    while (index != ZRP_NIL) {
        struct zrp_slot *slot = &pool->slots[index];
        uint64_t age = pool->current_frame - slot->retire_frame;
        if (slot->state == ZRP_RETIRED_PENDING && age >= pool->defer_frames)
            slot->state = ZRP_EVICTABLE;
        index = pool->retire_queue[index].next;
    }
}

enum zrp_err zrp_begin_frame(struct zrp_pool *pool, uint64_t frame)
{
    if (!zrp_pool_valid(pool))
        return ZRP_INVALID_ARG;
    if (frame < pool->current_frame)
        return ZRP_OUT_OF_RANGE;
    pool->current_frame = frame;
    promote_due(pool);
    return ZRP_OK;
}

static bool reclaimable(const struct zrp_pool *pool, uint32_t index)
{
    const struct zrp_slot *slot = &pool->slots[index];
    return slot->state == ZRP_EVICTABLE && !slot->pinned && !slot->refcount;
}

enum zrp_err zrp_collect_retired(struct zrp_pool *pool, bool reclaim,
                                 uint32_t *out_evicted)
{
    if (!out_evicted)
        return ZRP_INVALID_ARG;
    *out_evicted = 0;
    if (!zrp_pool_valid(pool))
        return ZRP_INVALID_ARG;
    promote_due(pool);
    if (!reclaim)
        return ZRP_OK;
    uint64_t eligible = 0;
    for (uint32_t i = pool->retire_head; i != ZRP_NIL;
         i = pool->retire_queue[i].next)
        eligible += reclaimable(pool, i);
    if (eligible > UINT64_MAX - pool->eviction_count)
        return ZRP_OVERFLOW;
    uint32_t index = pool->retire_head;
    while (index != ZRP_NIL) {
        uint32_t next = pool->retire_queue[index].next;
        if (reclaimable(pool, index)) {
            zrp_reclaim_slot(pool, index);
            (*out_evicted)++;
        }
        index = next;
    }
    return ZRP_OK;
}

enum zrp_err zrp_destroy(struct zrp_pool *pool, zrp_handle handle)
{
    uint32_t index;
    enum zrp_err result = zrp_lookup(pool, handle, &index);
    if (result != ZRP_OK)
        return result;
    if (!reclaimable(pool, index))
        return ZRP_DENIED;
    if (pool->eviction_count == UINT64_MAX)
        return ZRP_OVERFLOW;
    zrp_reclaim_slot(pool, index);
    return ZRP_OK;
}
