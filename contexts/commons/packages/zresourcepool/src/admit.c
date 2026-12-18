/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zrp_internal.h"

#include <string.h>

struct room_plan {
    uint32_t count;
};

static bool usable_free(const struct zrp_pool *pool)
{
    for (uint32_t i = pool->free_head; i != ZRP_NIL;
         i = pool->slots[i].hash_next) {
        if (pool->slots[i].generation)
            return true;
    }
    return false;
}

static bool candidate(const struct zrp_pool *pool, uint32_t index,
                      uint32_t protected_index)
{
    const struct zrp_slot *slot = &pool->slots[index];
    return index != protected_index && slot->state == ZRP_EVICTABLE &&
           !slot->pinned && !slot->refcount;
}

static bool fits(const struct zrp_pool *pool, uint64_t cpu, uint64_t gpu,
                 uint64_t add_cpu, uint64_t add_gpu, bool need_slot)
{
    if (need_slot || cpu > pool->max_cpu_bytes || gpu > pool->max_gpu_bytes)
        return false;
    return add_cpu <= pool->max_cpu_bytes - cpu &&
           add_gpu <= pool->max_gpu_bytes - gpu;
}

static enum zrp_err plan_room(const struct zrp_pool *pool, uint64_t add_cpu,
                              uint64_t add_gpu, bool need_slot,
                              uint32_t protected_index, struct room_plan *plan)
{
    plan->count = 0;
    uint64_t cpu = pool->cpu_bytes;
    uint64_t gpu = pool->gpu_bytes;
    if (protected_index != ZRP_NIL) {
        cpu -= pool->slots[protected_index].cpu_bytes;
        gpu -= pool->slots[protected_index].gpu_bytes;
    }
    need_slot = need_slot && !usable_free(pool);
    if (fits(pool, cpu, gpu, add_cpu, add_gpu, need_slot))
        return ZRP_OK;

    for (uint32_t i = pool->retire_head; i != ZRP_NIL;
         i = pool->retire_queue[i].next) {
        if (!candidate(pool, i, protected_index))
            continue;
        cpu -= pool->slots[i].cpu_bytes;
        gpu -= pool->slots[i].gpu_bytes;
        plan->count++;
        if (need_slot && pool->slots[i].generation < ZRP_GENERATION_MAX)
            need_slot = false;
        if (fits(pool, cpu, gpu, add_cpu, add_gpu, need_slot))
            break;
    }
    if (need_slot)
        return ZRP_CAPACITY;
    if (!fits(pool, cpu, gpu, add_cpu, add_gpu, false))
        return ZRP_BUDGET_EXCEEDED;
    if (plan->count > UINT64_MAX - pool->eviction_count)
        return ZRP_OVERFLOW;
    return ZRP_OK;
}

static void commit_room(struct zrp_pool *pool, uint32_t protected_index,
                        const struct room_plan *plan)
{
    uint32_t remaining = plan->count;
    uint32_t index = pool->retire_head;
    while (remaining && index != ZRP_NIL) {
        uint32_t next = pool->retire_queue[index].next;
        if (candidate(pool, index, protected_index)) {
            zrp_reclaim_slot(pool, index);
            remaining--;
        }
        index = next;
    }
}

static uint32_t take_free(struct zrp_pool *pool)
{
    while (pool->free_head != ZRP_NIL) {
        uint32_t index = pool->free_head;
        pool->free_head = pool->slots[index].hash_next;
        if (pool->slots[index].generation)
            return index;
    }
    return ZRP_NIL;
}

static void admit(struct zrp_pool *pool, uint32_t index,
                  const struct zrp_desc *desc)
{
    struct zrp_slot *slot = &pool->slots[index];
    uint32_t generation = slot->generation;
    memset(slot, 0, sizeof *slot);
    slot->key = desc->key;
    slot->data = desc->data;
    slot->cpu_bytes = desc->cpu_bytes;
    slot->gpu_bytes = desc->gpu_bytes;
    slot->asset_rev = desc->asset_rev;
    slot->generation = generation;
    slot->refcount = 1;
    slot->state = ZRP_ACTIVE;
    uint32_t bucket = zrp_key_bucket(pool, &desc->key);
    slot->hash_next = pool->buckets[bucket];
    pool->buckets[bucket] = index;
    pool->cpu_bytes += desc->cpu_bytes;
    pool->gpu_bytes += desc->gpu_bytes;
}

enum zrp_err zrp_acquire(struct zrp_pool *pool, const struct zrp_desc *desc,
                         zrp_handle *out)
{
    if (out)
        *out = ZRP_HANDLE_NULL;
    if (!zrp_pool_valid(pool) || !desc || !out || !desc->data ||
        !zrp_key_valid(&desc->key))
        return ZRP_INVALID_ARG;
    uint32_t index = zrp_find_key(pool, &desc->key);
    if (index != ZRP_NIL) {
        enum zrp_err result = zrp_reference(pool, index, true);
        if (result == ZRP_OK)
            *out = zrp_slot_handle(pool, index);
        return result;
    }

    struct room_plan plan;
    enum zrp_err result = plan_room(pool, desc->cpu_bytes, desc->gpu_bytes,
                                    true, ZRP_NIL, &plan);
    if (result != ZRP_OK)
        return result;
    commit_room(pool, ZRP_NIL, &plan);
    index = take_free(pool);
    if (index == ZRP_NIL)
        return ZRP_CORRUPT;
    admit(pool, index, desc);
    *out = zrp_slot_handle(pool, index);
    return ZRP_OK;
}

enum zrp_err zrp_hot_replace(struct zrp_pool *pool, zrp_handle handle,
                             const struct zrp_payload *next)
{
    if (!next || !next->data)
        return ZRP_INVALID_ARG;
    uint32_t index;
    enum zrp_err result = zrp_lookup(pool, handle, &index);
    if (result != ZRP_OK)
        return result;
    struct zrp_slot *slot = &pool->slots[index];
    if (slot->asset_rev == UINT64_MAX)
        return ZRP_OVERFLOW;
    struct room_plan plan;
    result = plan_room(pool, next->cpu_bytes, next->gpu_bytes, false, index, &plan);
    if (result != ZRP_OK)
        return result;
    commit_room(pool, index, &plan);
    pool->cpu_bytes = pool->cpu_bytes - slot->cpu_bytes + next->cpu_bytes;
    pool->gpu_bytes = pool->gpu_bytes - slot->gpu_bytes + next->gpu_bytes;
    slot->data = next->data;
    slot->cpu_bytes = next->cpu_bytes;
    slot->gpu_bytes = next->gpu_bytes;
    slot->asset_rev++;
    return ZRP_OK;
}
