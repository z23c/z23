/* SPDX-License-Identifier: Apache-2.0
 * Purpose: deterministic residency budgets, LRU eviction, and device recovery. */
#include "zvram_internal.h"

#include <string.h>

static bool valid_ledger(const struct zvram_residency *ledger)
{
    if (!ledger || !ledger->resources || !ledger->resource_capacity ||
        !ledger->budget_bytes || !ledger->device_epoch) return false;
    return ledger->resource_count <= ledger->resource_capacity &&
           ledger->resident_bytes <= ledger->budget_bytes;
}

static int compare_resource(zvram_handle_t handle, uint32_t generation,
                            const struct zvram_resource *resource)
{
    if (handle < resource->handle) return -1;
    if (handle > resource->handle) return 1;
    if (generation < resource->generation) return -1;
    if (generation > resource->generation) return 1;
    return 0;
}

static size_t lower_bound(const struct zvram_residency *ledger,
                          zvram_handle_t handle, uint32_t generation)
{
    size_t low = 0, high = ledger->resource_count;
    while (low < high) {
        size_t middle = low + (high - low) / 2;
        if (compare_resource(handle, generation, &ledger->resources[middle]) > 0)
            low = middle + 1;
        else
            high = middle;
    }
    return low;
}

static size_t find_index(const struct zvram_residency *ledger,
                         zvram_handle_t handle, uint32_t generation)
{
    size_t index = lower_bound(ledger, handle, generation);
    if (index < ledger->resource_count &&
        compare_resource(handle, generation, &ledger->resources[index]) == 0)
        return index;
    return SIZE_MAX;
}

static bool valid_kind(enum zvram_resource_kind kind)
{
    switch (kind) {
    case ZVRAM_TEXTURE:
    case ZVRAM_MESHLET_PAGE:
    case ZVRAM_BUFFER:
    case ZVRAM_TLAS:
    case ZVRAM_BLAS:
        return true;
    }
    return false;
}

enum zvram_status zvram_residency_init(struct zvram_residency *ledger,
                                       struct zvram_resource *resources,
                                       size_t capacity, uint64_t budget)
{
    if (!ledger) return ZVR_ERR_INVALID;
    memset(ledger, 0, sizeof(*ledger));
    if (!resources || !capacity || !budget) return ZVR_ERR_INVALID;
    ledger->resources = resources;
    ledger->resource_capacity = capacity;
    ledger->budget_bytes = budget;
    ledger->device_epoch = 1;
    return ZVR_OK;
}

enum zvram_status zvram_residency_add(struct zvram_residency *ledger,
                                      const struct zvram_resource_desc *desc)
{
    if (!valid_ledger(ledger) || !desc || !desc->content_hash || !desc->handle ||
        !desc->generation || !desc->byte_size || !valid_kind(desc->kind))
        return ZVR_ERR_INVALID;
    if (ledger->device_lost) return ZVR_ERR_STATE;
    size_t index = lower_bound(ledger, desc->handle, desc->generation);
    if (index < ledger->resource_count &&
        compare_resource(desc->handle, desc->generation, &ledger->resources[index]) == 0)
        return ZVR_ERR_STATE;
    if (ledger->resource_count == ledger->resource_capacity) return ZVR_ERR_NO_SPACE;
    if (desc->byte_size > ledger->budget_bytes - ledger->resident_bytes)
        return ZVR_ERR_BUDGET;
    memmove(ledger->resources + index + 1, ledger->resources + index,
            (ledger->resource_count - index) * sizeof(*ledger->resources));
    struct zvram_resource *resource = &ledger->resources[index];
    *resource = (struct zvram_resource){
        .handle = desc->handle, .generation = desc->generation,
        .pin_count = desc->pin_count, .kind = desc->kind, .state = ZVRAM_RESIDENT,
        .byte_size = desc->byte_size, .last_used_frame = desc->last_used_frame
    };
    memcpy(resource->content_hash, desc->content_hash, sizeof(resource->content_hash));
    ++ledger->resource_count;
    ledger->resident_bytes += desc->byte_size;
    return ZVR_OK;
}

const struct zvram_resource *zvram_residency_find(const struct zvram_residency *ledger,
                                                  zvram_handle_t handle,
                                                  uint32_t generation)
{
    if (!valid_ledger(ledger)) return NULL;
    size_t index = find_index(ledger, handle, generation);
    return index == SIZE_MAX ? NULL : &ledger->resources[index];
}

enum zvram_status zvram_residency_touch(struct zvram_residency *ledger,
                                        zvram_handle_t handle, uint32_t generation,
                                        uint64_t frame)
{
    if (!valid_ledger(ledger)) return ZVR_ERR_INVALID;
    size_t index = find_index(ledger, handle, generation);
    if (index == SIZE_MAX) return ZVR_ERR_NOT_FOUND;
    struct zvram_resource *resource = &ledger->resources[index];
    if (resource->state != ZVRAM_RESIDENT) return ZVR_ERR_STATE;
    if (frame < resource->last_used_frame) return ZVR_ERR_INVALID;
    resource->last_used_frame = frame;
    return ZVR_OK;
}

enum zvram_status zvram_residency_pin(struct zvram_residency *ledger,
                                      zvram_handle_t handle, uint32_t generation,
                                      bool pin)
{
    if (!valid_ledger(ledger)) return ZVR_ERR_INVALID;
    size_t index = find_index(ledger, handle, generation);
    if (index == SIZE_MAX) return ZVR_ERR_NOT_FOUND;
    struct zvram_resource *resource = &ledger->resources[index];
    if (resource->state == ZVRAM_EVICTED) return ZVR_ERR_STATE;
    if (pin && resource->pin_count == UINT32_MAX) return ZVR_ERR_STATE;
    if (!pin && !resource->pin_count) return ZVR_ERR_STATE;
    resource->pin_count += pin ? 1 : (uint32_t)-1;
    return ZVR_OK;
}

static bool is_selected(const struct zvram_resource_ref *refs, size_t count,
                        const struct zvram_resource *resource)
{
    for (size_t i = 0; i < count; ++i)
        if (refs[i].handle == resource->handle &&
            refs[i].generation == resource->generation) return true;
    return false;
}

static bool older(const struct zvram_resource *a, const struct zvram_resource *b)
{
    if (a->last_used_frame != b->last_used_frame)
        return a->last_used_frame < b->last_used_frame;
    if (a->handle != b->handle) return a->handle < b->handle;
    return a->generation < b->generation;
}

static size_t select_victim(const struct zvram_residency *ledger,
                            const struct zvram_resource_ref *refs, size_t count)
{
    size_t best = SIZE_MAX;
    for (size_t i = 0; i < ledger->resource_count; ++i) {
        const struct zvram_resource *resource = &ledger->resources[i];
        if (resource->state != ZVRAM_RESIDENT || resource->pin_count ||
            is_selected(refs, count, resource)) continue;
        if (best == SIZE_MAX || older(resource, &ledger->resources[best])) best = i;
    }
    return best;
}

enum zvram_status zvram_residency_evict(struct zvram_residency *ledger,
                                        uint64_t incoming,
                                        struct zvram_resource_ref *victims,
                                        size_t capacity, size_t *out_count)
{
    if (!out_count) return ZVR_ERR_INVALID;
    *out_count = 0;
    if (!valid_ledger(ledger) || (capacity && !victims)) return ZVR_ERR_INVALID;
    if (incoming > ledger->budget_bytes) return ZVR_ERR_BUDGET;
    uint64_t available = ledger->budget_bytes - ledger->resident_bytes;
    if (incoming <= available) return ZVR_OK;
    uint64_t needed = incoming - available, freed = 0;
    size_t count = 0;
    while (freed < needed) {
        size_t index = select_victim(ledger, victims, count);
        if (index == SIZE_MAX || count == capacity) return ZVR_ERR_BUDGET;
        const struct zvram_resource *resource = &ledger->resources[index];
        victims[count++] = (struct zvram_resource_ref){
            .handle = resource->handle, .generation = resource->generation,
            .byte_size = resource->byte_size
        };
        freed += resource->byte_size;
    }
    for (size_t i = 0; i < count; ++i) {
        size_t index = find_index(ledger, victims[i].handle, victims[i].generation);
        ledger->resources[index].state = ZVRAM_EVICTED;
        ledger->resident_bytes -= ledger->resources[index].byte_size;
    }
    *out_count = count;
    return ZVR_OK;
}

enum zvram_status zvram_residency_forget(struct zvram_residency *ledger,
                                         zvram_handle_t handle, uint32_t generation)
{
    if (!valid_ledger(ledger)) return ZVR_ERR_INVALID;
    size_t index = find_index(ledger, handle, generation);
    if (index == SIZE_MAX) return ZVR_ERR_NOT_FOUND;
    if (ledger->resources[index].state != ZVRAM_EVICTED ||
        ledger->resources[index].pin_count) return ZVR_ERR_STATE;
    --ledger->resource_count;
    memmove(ledger->resources + index, ledger->resources + index + 1,
            (ledger->resource_count - index) * sizeof(*ledger->resources));
    return ZVR_OK;
}

enum zvram_status zvram_mark_device_lost(struct zvram_residency *ledger)
{
    if (!valid_ledger(ledger)) return ZVR_ERR_INVALID;
    if (ledger->device_lost) return ZVR_OK;
    if (ledger->device_epoch == UINT64_MAX) return ZVR_ERR_STATE;
    for (size_t i = 0; i < ledger->resource_count; ++i)
        if (ledger->resources[i].state != ZVRAM_EVICTED)
            ledger->resources[i].state = ZVRAM_NEEDS_REUPLOAD;
    ledger->resident_bytes = 0;
    ledger->device_lost = true;
    ++ledger->device_epoch;
    return ZVR_OK;
}

enum zvram_status zvram_residency_begin_recovery(struct zvram_residency *ledger)
{
    if (!valid_ledger(ledger)) return ZVR_ERR_INVALID;
    if (!ledger->device_lost) return ZVR_ERR_STATE;
    ledger->device_lost = false;
    return ZVR_OK;
}

enum zvram_status zvram_mark_reuploaded(struct zvram_residency *ledger,
                                        zvram_handle_t handle, uint32_t generation,
                                        const uint8_t content_hash[32])
{
    if (!valid_ledger(ledger) || !content_hash) return ZVR_ERR_INVALID;
    size_t index = find_index(ledger, handle, generation);
    if (index == SIZE_MAX) return ZVR_ERR_NOT_FOUND;
    struct zvram_resource *resource = &ledger->resources[index];
    if (ledger->device_lost || resource->state != ZVRAM_NEEDS_REUPLOAD)
        return ZVR_ERR_STATE;
    if (memcmp(resource->content_hash, content_hash, sizeof(resource->content_hash)))
        return ZVR_ERR_CONTENT;
    if (resource->byte_size > ledger->budget_bytes - ledger->resident_bytes)
        return ZVR_ERR_BUDGET;
    resource->state = ZVRAM_RESIDENT;
    ledger->resident_bytes += resource->byte_size;
    return ZVR_OK;
}

static uint64_t hash_resource(uint64_t hash, const struct zvram_resource *resource)
{
    hash = zvr_hash_u64(hash, resource->handle);
    hash = zvr_hash_u64(hash, resource->generation);
    hash = zvr_hash_u64(hash, resource->pin_count);
    hash = zvr_hash_u64(hash, (uint64_t)resource->kind);
    hash = zvr_hash_u64(hash, (uint64_t)resource->state);
    hash = zvr_hash_u64(hash, resource->byte_size);
    hash = zvr_hash_u64(hash, resource->last_used_frame);
    return zvr_hash_bytes(hash, resource->content_hash, sizeof(resource->content_hash));
}

uint64_t zvram_digest(const struct zvram_residency *ledger)
{
    if (!valid_ledger(ledger)) return 0;
    uint64_t hash = UINT64_C(14695981039346656037);
    hash = zvr_hash_u64(hash, ledger->budget_bytes);
    hash = zvr_hash_u64(hash, ledger->resident_bytes);
    hash = zvr_hash_u64(hash, ledger->device_epoch);
    hash = zvr_hash_u64(hash, ledger->device_lost);
    hash = zvr_hash_u64(hash, ledger->resource_count);
    for (size_t i = 0; i < ledger->resource_count; ++i)
        hash = hash_resource(hash, &ledger->resources[i]);
    return hash;
}
