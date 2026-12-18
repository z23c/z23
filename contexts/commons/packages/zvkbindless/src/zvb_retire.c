/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zvkbindless/zvkbindless.h"

static size_t retire_tail(const zvb_table *table)
{
    const size_t to_end = table->retire_capacity - table->retire_head;
    return table->retire_count < to_end ? table->retire_head + table->retire_count
                                       : table->retire_count - to_end;
}

zvb_result zvb_retire(zvb_table *table, zvb_handle handle)
{
    zvb_descriptor ignored;
    const zvb_result result = zvb_lookup(table, handle, &ignored);
    if (result != ZVB_OK)
        return result;
    if (table->has_completed_frame && table->current_frame <= table->completed_frame)
        return ZVB_FRAME_ORDER;
    if (table->current_frame > UINT64_MAX - table->frames_in_flight)
        return ZVB_FRAME_OVERFLOW;
    if (table->retire_count == table->retire_capacity)
        return ZVB_RETIRE_FULL;

    const zvb_kind kind = zvb_handle_kind(handle);
    const zvb_pool_config *storage = &table->pools[kind].storage;
    const uint32_t offset = zvb_handle_index(handle) - storage->first_index;
    table->retirements[retire_tail(table)] = (zvb_retirement){
        .frame = table->current_frame + table->frames_in_flight,
        .offset = offset,
        .kind = kind
    };
    ++table->retire_count;

    zvb_slot *slot = &storage->slots[offset];
    slot->live = false;
    slot->published = false;
    slot->generation = (uint16_t)((slot->generation + 1u) & ZVB_GENERATION_MASK);
    storage->dirty_words[offset / ZVB_DIRTY_WORD_BITS] &= ~(UINT64_C(1) << (offset % ZVB_DIRTY_WORD_BITS));
    return ZVB_OK;
}

zvb_result zvb_release(zvb_table *table, zvb_handle handle)
{
    return zvb_retire(table, handle);
}

static void reclaim_slot(zvb_table *table, const zvb_retirement *retired)
{
    zvb_pool *pool = &table->pools[retired->kind];
    zvb_slot *slot = &pool->storage.slots[retired->offset];
    /* Generation zero quarantines this physical slot for the table's lifetime. */
    if (slot->generation != 0) {
        slot->next = pool->free_head;
        pool->free_head = retired->offset;
    }
}

zvb_result zvb_advance_frame(zvb_table *table, uint64_t completed_frame)
{
    if (!table || !table->frames_in_flight)
        return ZVB_INVALID_ARGUMENT;
    if (table->has_completed_frame && completed_frame < table->completed_frame)
        return ZVB_FRAME_ORDER;
    table->completed_frame = completed_frame;
    table->has_completed_frame = true;

    /* Open frames increase monotonically and the lag is fixed, so FIFO order
     * is also fence order, including across physical ring wraps. */
    while (table->retire_count != 0) {
        const zvb_retirement *retired = &table->retirements[table->retire_head];
        if (retired->frame > completed_frame)
            break;
        reclaim_slot(table, retired);
        ++table->retire_head;
        if (table->retire_head == table->retire_capacity)
            table->retire_head = 0;
        --table->retire_count;
    }
    return ZVB_OK;
}
