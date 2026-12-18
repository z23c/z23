/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zvkbindless/zvkbindless.h"

static uint64_t dirty_bit(uint32_t offset)
{
    return UINT64_C(1) << (offset % ZVB_DIRTY_WORD_BITS);
}

static bool is_dirty(const zvb_pool_config *storage, uint32_t offset)
{
    return (storage->dirty_words[offset / ZVB_DIRTY_WORD_BITS] & dirty_bit(offset)) != 0;
}

static uint32_t next_dirty(const zvb_pool_config *storage, uint32_t offset)
{
    while (offset < storage->count) {
        const uint64_t word = storage->dirty_words[offset / ZVB_DIRTY_WORD_BITS];
        if ((word >> (offset % ZVB_DIRTY_WORD_BITS)) == 0) {
            offset += ZVB_DIRTY_WORD_BITS - offset % ZVB_DIRTY_WORD_BITS;
        } else {
            while (!is_dirty(storage, offset))
                ++offset;
            return offset;
        }
    }
    return storage->count;
}

static zvb_result flush_pool(const zvb_pool_config *storage, zvb_kind kind,
                             zvb_write_fn writer, void *context, size_t *accepted)
{
    uint32_t first = next_dirty(storage, 0);
    while (first < storage->count) {
        uint32_t end = first + 1;
        while (end < storage->count && is_dirty(storage, end))
            ++end;

        const zvb_descriptor_write write = {
            .kind = kind,
            .first_index = storage->first_index + first,
            .count = end - first,
            .descriptors = &storage->descriptors[first]
        };
        if (!writer(context, &write))
            return ZVB_WRITE_FAILED;
        ++*accepted;
        for (uint32_t i = first; i < end; ++i) {
            storage->dirty_words[i / ZVB_DIRTY_WORD_BITS] &= ~dirty_bit(i);
            storage->slots[i].published = true;
        }
        first = next_dirty(storage, end);
    }
    return ZVB_OK;
}

zvb_result zvb_flush_updates(zvb_table *table, zvb_write_fn writer,
                            void *context, size_t *batch_count)
{
    if (batch_count)
        *batch_count = 0;
    if (!table || !table->frames_in_flight || !writer)
        return ZVB_INVALID_ARGUMENT;
    if (table->has_completed_frame && table->current_frame <= table->completed_frame)
        return ZVB_FRAME_ORDER;

    size_t accepted = 0;
    zvb_result result = ZVB_OK;
    for (zvb_kind kind = ZVB_SAMPLED_IMAGE; kind < ZVB_KIND_COUNT; ++kind) {
        result = flush_pool(&table->pools[kind].storage, kind, writer, context, &accepted);
        if (result != ZVB_OK)
            break;
    }
    if (batch_count)
        *batch_count = accepted;
    return result;
}

static zvb_result material_index(const zvb_table *table, zvb_handle handle,
                                 zvb_kind kind, uint32_t *index)
{
    if (handle == ZVB_INVALID_HANDLE) {
        *index = ZVB_GPU_INVALID_INDEX;
        return ZVB_OK;
    }
    if (zvb_handle_kind(handle) != kind)
        return ZVB_INVALID_ARGUMENT;
    zvb_descriptor ignored;
    const zvb_result result = zvb_lookup(table, handle, &ignored);
    if (result != ZVB_OK)
        return result;
    const zvb_pool_config *storage = &table->pools[kind].storage;
    const uint32_t value = zvb_handle_index(handle);
    if (!storage->slots[value - storage->first_index].published)
        return ZVB_UNPUBLISHED;
    *index = value;
    return ZVB_OK;
}

zvb_result zvb_pack_material_ref(const zvb_table *table, zvb_handle albedo,
                                zvb_handle normal, zvb_handle orm,
                                zvb_handle emissive, zvb_handle sampler,
                                zvb_gpu_material_ref *material)
{
    if (!table || !table->frames_in_flight || !material)
        return ZVB_INVALID_ARGUMENT;
    zvb_gpu_material_ref packed;
    uint32_t *const fields[] = {&packed.albedo, &packed.normal, &packed.orm,
                                &packed.emissive, &packed.sampler};
    const zvb_handle handles[] = {albedo, normal, orm, emissive, sampler};
    const zvb_kind kinds[] = {ZVB_SAMPLED_IMAGE, ZVB_SAMPLED_IMAGE, ZVB_SAMPLED_IMAGE,
                              ZVB_SAMPLED_IMAGE, ZVB_SAMPLER};
    for (size_t i = 0; i < sizeof handles / sizeof handles[0]; ++i) {
        const zvb_result result = material_index(table, handles[i], kinds[i], fields[i]);
        if (result != ZVB_OK)
            return result;
    }
    *material = packed;
    return ZVB_OK;
}
