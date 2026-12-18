/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"
#include <string.h>

static bool valid_partition(uint32_t capacity, uint32_t static_count, uint32_t frames)
{
    if (static_count > capacity || frames > ZD12_MAX_FRAMES)
        return false;
    uint32_t transient = capacity - static_count;
    return frames ? transient && transient % frames == 0 : transient == 0;
}

zd12_result zd12_desc_heap_init(zd12_heap *h, zd12_slot *slots, uint32_t capacity, uint32_t type,
                               uint32_t tier, uint32_t static_count, uint32_t frames)
{
    if (!h || !slots || type > ZD12_HEAP_SAMPLER || tier < 1 || tier > 3)
        return ZCONTRACT_INVALID_ARG;
    const uint32_t limit = type == ZD12_HEAP_SAMPLER ? 2048 : 1000000;
    if (!capacity || capacity > limit || !valid_partition(capacity, static_count, frames))
        return ZCONTRACT_OUT_OF_RANGE;
    *h = (zd12_heap){
        .slots = slots, .capacity = capacity, .type = type, .static_count = static_count,
        .frame_count = frames, .frame_size = frames ? (capacity - static_count) / frames : 0
    };
    for (uint32_t i = 0; i < capacity; ++i)
        slots[i] = (zd12_slot){.generation = 1};
    return ZCONTRACT_OK;
}

static uint32_t frame_start(const zd12_heap *h, uint32_t frame)
{
    return h->static_count + frame * h->frame_size;
}

static void release_slot(zd12_heap *h, uint32_t i)
{
    zd12_slot *slot = &h->slots[i];
    if (!slot->live)
        return;
    slot->live = false;
    slot->generation = slot->generation == ZCONTRACT_GENERATION_MAX ? 0 : slot->generation + 1;
    --h->live;
}

zd12_result zd12_desc_heap_alloc(zd12_heap *h, uint32_t frame, zcontract_handle *out)
{
    if (!h || !h->slots || !out)
        return ZCONTRACT_INVALID_ARG;
    uint32_t start = 0, end = h->static_count;
    if (frame != ZD12_STATIC) {
        if (frame >= h->frame_count)
            return ZCONTRACT_OUT_OF_RANGE;
        if (h->fences[frame])
            return ZCONTRACT_DENIED;
        start = frame_start(h, frame) + h->cursor[frame];
        end = frame_start(h, frame + 1);
    }
    for (uint32_t i = start; i < end; ++i) {
        if (h->slots[i].live || !h->slots[i].generation)
            continue;
        h->slots[i].live = true;
        ++h->live;
        if (frame != ZD12_STATIC)
            h->cursor[frame] = i + 1 - frame_start(h, frame);
        *out = zcontract_handle_pack(i, h->slots[i].generation, (uint8_t)(h->type + 1));
        return ZCONTRACT_OK;
    }
    return ZCONTRACT_CAPACITY;
}

zd12_result zd12_desc_heap_free(zd12_heap *h, zcontract_handle handle)
{
    if (!h || !h->slots)
        return ZCONTRACT_INVALID_ARG;
    struct zcontract_parts p = zcontract_handle_unpack(handle);
    if (p.type_tag != h->type + 1 || p.index >= h->capacity)
        return ZCONTRACT_STALE_HANDLE;
    const zd12_slot *slot = &h->slots[p.index];
    if (!slot->live || slot->generation != p.generation)
        return ZCONTRACT_STALE_HANDLE;
    if (p.index >= h->static_count) {
        uint32_t frame = (p.index - h->static_count) / h->frame_size;
        if (h->fences[frame])
            return ZCONTRACT_DENIED;
    }
    release_slot(h, p.index);
    return ZCONTRACT_OK;
}

zd12_result zd12_desc_frame_seal(zd12_heap *h, uint32_t frame, uint64_t fence)
{
    if (!h || !h->slots || frame >= h->frame_count || !fence)
        return ZCONTRACT_INVALID_ARG;
    if (h->fences[frame])
        return ZCONTRACT_DENIED;
    h->fences[frame] = fence;
    return ZCONTRACT_OK;
}

zd12_result zd12_desc_frame_begin(zd12_heap *h, uint32_t frame, uint64_t completed)
{
    if (!h || !h->slots || frame >= h->frame_count)
        return ZCONTRACT_INVALID_ARG;
    if (h->fences[frame] > completed)
        return ZCONTRACT_DENIED;
    for (uint32_t i = frame_start(h, frame); i < frame_start(h, frame + 1); ++i)
        release_slot(h, i);
    h->fences[frame] = 0;
    h->cursor[frame] = 0;
    return ZCONTRACT_OK;
}

void zd12_heap_reset(zd12_heap *h)
{
    for (uint32_t i = 0; i < h->capacity; ++i)
        release_slot(h, i);
    memset(h->fences, 0, sizeof(h->fences));
    memset(h->cursor, 0, sizeof(h->cursor));
}
