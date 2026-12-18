/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zvkbindless/zvkbindless.h"

#define ZVB_KIND_SHIFT (ZVB_INDEX_BITS + ZVB_GENERATION_BITS)

static bool valid_kind(zvb_kind kind)
{
    return kind >= ZVB_SAMPLED_IMAGE && kind < ZVB_KIND_COUNT;
}

zvb_handle zvb_handle_pack(zvb_kind kind, uint32_t index, uint32_t generation)
{
    if (!valid_kind(kind) || index > ZVB_INDEX_MASK ||
        generation == 0 || generation > ZVB_GENERATION_MASK)
        return ZVB_INVALID_HANDLE;
    return ((uint32_t)kind << ZVB_KIND_SHIFT) |
           (generation << ZVB_INDEX_BITS) | index;
}

zvb_kind zvb_handle_kind(zvb_handle handle)
{
    return (zvb_kind)(handle >> ZVB_KIND_SHIFT);
}

uint32_t zvb_handle_index(zvb_handle handle)
{
    return handle & ZVB_INDEX_MASK;
}

uint32_t zvb_handle_generation(zvb_handle handle)
{
    return (handle >> ZVB_INDEX_BITS) & ZVB_GENERATION_MASK;
}

uint32_t zvb_dirty_word_count(uint32_t count)
{
    return count / ZVB_DIRTY_WORD_BITS + (count % ZVB_DIRTY_WORD_BITS != 0);
}

static bool valid_config(const zvb_pool_config *config)
{
    if (config->count == 0)
        return true;
    return config->first_index <= ZVB_INDEX_MASK &&
           config->count <= ZVB_MAX_SLOTS - config->first_index &&
           sizeof *config->slots <= SIZE_MAX / config->count &&
           sizeof *config->descriptors <= SIZE_MAX / config->count &&
           config->slots && config->descriptors && config->dirty_words;
}

static void init_pool(zvb_pool *pool, const zvb_pool_config *config)
{
    pool->storage = *config;
    pool->free_head = config->count ? 0 : UINT32_MAX;
    for (uint32_t i = 0; i < config->count; ++i) {
        const uint32_t next = i + 1 < config->count ? i + 1 : UINT32_MAX;
        config->slots[i] = (zvb_slot){.next = next, .generation = 1};
    }
    for (uint32_t i = 0; i < zvb_dirty_word_count(config->count); ++i)
        config->dirty_words[i] = 0;
}

zvb_result zvb_init(zvb_table *table, const zvb_pool_config pools[ZVB_KIND_COUNT],
                    zvb_retirement *retirements, size_t retire_capacity,
                    uint64_t frames_in_flight)
{
    if (!table || !pools || !retirements || retire_capacity == 0 ||
        retire_capacity > SIZE_MAX / sizeof *retirements || frames_in_flight == 0)
        return ZVB_INVALID_ARGUMENT;
    for (zvb_kind kind = ZVB_SAMPLED_IMAGE; kind < ZVB_KIND_COUNT; ++kind) {
        if (!valid_config(&pools[kind]))
            return ZVB_INVALID_ARGUMENT;
    }
    *table = (zvb_table){
        .retirements = retirements,
        .retire_capacity = retire_capacity,
        .frames_in_flight = frames_in_flight
    };
    for (zvb_kind kind = ZVB_SAMPLED_IMAGE; kind < ZVB_KIND_COUNT; ++kind)
        init_pool(&table->pools[kind], &pools[kind]);
    return ZVB_OK;
}

static bool frame_open(const zvb_table *table)
{
    return !table->has_completed_frame || table->current_frame > table->completed_frame;
}

zvb_result zvb_begin_frame(zvb_table *table, uint64_t frame)
{
    if (!table || !table->frames_in_flight)
        return ZVB_INVALID_ARGUMENT;
    if (frame <= table->current_frame ||
        (table->has_completed_frame && frame <= table->completed_frame))
        return ZVB_FRAME_ORDER;
    table->current_frame = frame;
    return ZVB_OK;
}

static zvb_slot *live_slot(const zvb_table *table, zvb_handle handle)
{
    const zvb_kind kind = zvb_handle_kind(handle);
    if (!valid_kind(kind))
        return NULL;
    const zvb_pool_config *storage = &table->pools[kind].storage;
    const uint32_t index = zvb_handle_index(handle);
    if (index < storage->first_index || index - storage->first_index >= storage->count)
        return NULL;
    zvb_slot *slot = &storage->slots[index - storage->first_index];
    if (!slot->live || slot->generation != zvb_handle_generation(handle))
        return NULL;
    return slot;
}

static void stage_descriptor(zvb_pool_config *storage, uint32_t offset,
                             zvb_descriptor descriptor)
{
    storage->descriptors[offset] = descriptor;
    storage->dirty_words[offset / ZVB_DIRTY_WORD_BITS] |= UINT64_C(1) << (offset % ZVB_DIRTY_WORD_BITS);
    storage->slots[offset].published = false;
}

zvb_result zvb_acquire(zvb_table *table, zvb_kind kind, zvb_descriptor descriptor,
                       zvb_handle *handle)
{
    if (!handle)
        return ZVB_INVALID_ARGUMENT;
    *handle = ZVB_INVALID_HANDLE;
    if (!table || !table->frames_in_flight || !valid_kind(kind))
        return ZVB_INVALID_ARGUMENT;
    if (!frame_open(table))
        return ZVB_FRAME_ORDER;
    zvb_pool *pool = &table->pools[kind];
    const uint32_t offset = pool->free_head;
    if (offset == UINT32_MAX)
        return ZVB_EXHAUSTED;
    zvb_slot *slot = &pool->storage.slots[offset];
    pool->free_head = slot->next;
    slot->live = true;
    slot->used = false;
    stage_descriptor(&pool->storage, offset, descriptor);
    *handle = zvb_handle_pack(kind, pool->storage.first_index + offset, slot->generation);
    return ZVB_OK;
}

zvb_result zvb_lookup(const zvb_table *table, zvb_handle handle, zvb_descriptor *descriptor)
{
    if (!table || !table->frames_in_flight || !descriptor)
        return ZVB_INVALID_ARGUMENT;
    if (!live_slot(table, handle))
        return ZVB_STALE_HANDLE;
    const zvb_pool_config *storage = &table->pools[zvb_handle_kind(handle)].storage;
    *descriptor = storage->descriptors[zvb_handle_index(handle) - storage->first_index];
    return ZVB_OK;
}

zvb_result zvb_update(zvb_table *table, zvb_handle handle, zvb_descriptor descriptor)
{
    if (!table || !table->frames_in_flight)
        return ZVB_INVALID_ARGUMENT;
    zvb_slot *slot = live_slot(table, handle);
    if (!slot)
        return ZVB_STALE_HANDLE;
    if (!frame_open(table))
        return ZVB_FRAME_ORDER;
    if (slot->used && (!table->has_completed_frame || slot->last_use > table->completed_frame))
        return ZVB_BUSY;
    zvb_pool_config *storage = &table->pools[zvb_handle_kind(handle)].storage;
    stage_descriptor(storage, zvb_handle_index(handle) - storage->first_index, descriptor);
    return ZVB_OK;
}

zvb_result zvb_mark_used(zvb_table *table, zvb_handle handle)
{
    if (!table || !table->frames_in_flight)
        return ZVB_INVALID_ARGUMENT;
    zvb_slot *slot = live_slot(table, handle);
    if (!slot)
        return ZVB_STALE_HANDLE;
    if (!frame_open(table))
        return ZVB_FRAME_ORDER;
    if (!slot->published)
        return ZVB_UNPUBLISHED;
    slot->last_use = table->current_frame;
    slot->used = true;
    return ZVB_OK;
}
