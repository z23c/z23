/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

#include <string.h>

static bool rollback_held(const zhotload *m, size_t revision)
{
    for (size_t i = 0; i < m->slot_count; ++i)
        if (m->slots[i].previous_revision == revision) return true;
    return false;
}

static void collect(zhotload *m)
{
    for (size_t i = 0; i < m->revision_capacity; ++i) {
        zhotload_revision *r = &m->revisions[i];
        if (r->state != ZHOTLOAD_REV_RETIRING || r->reader_count || r->pin_count)
            continue;
        if (r->retire_fence > m->completed_fence || rollback_held(m, i)) continue;
        memset(r, 0, sizeof(*r));
        --m->revision_count;
    }
}

zhotload_status zhotload_complete_fence(zhotload *m, uint64_t completed_fence)
{
    if (!m) return ZHOTLOAD_ERR_NULL;
    zhotload_status ready = zhl_mutable(m);
    if (ready != ZHOTLOAD_OK) return ready;
    if (completed_fence < m->completed_fence || completed_fence > m->issued_fence)
        return ZHOTLOAD_ERR_FENCE;
    m->completed_fence = completed_fence;
    collect(m);
    return ZHOTLOAD_OK;
}

bool zhotload_can_rollback(const zhotload *m, uint64_t asset_id)
{
    if (!zhl_ready(m)) return false;
    size_t slot = zhl_find_slot(m, asset_id);
    return slot != ZHOTLOAD_NONE &&
           m->slots[slot].previous_revision != ZHOTLOAD_NONE;
}

zhotload_status zhotload_accept(zhotload *m, uint64_t asset_id)
{
    if (!m) return ZHOTLOAD_ERR_NULL;
    zhotload_status ready = zhl_mutable(m);
    if (ready != ZHOTLOAD_OK) return ready;
    if (m->tx_active) return ZHOTLOAD_ERR_STATE;
    size_t slot = zhl_find_slot(m, asset_id);
    if (slot == ZHOTLOAD_NONE) return ZHOTLOAD_ERR_NOT_FOUND;
    if (m->slots[slot].previous_revision == ZHOTLOAD_NONE)
        return ZHOTLOAD_ERR_STATE;
    m->slots[slot].previous_revision = ZHOTLOAD_NONE;
    collect(m);
    return ZHOTLOAD_OK;
}

zhotload_status zhotload_rollback(zhotload *m, uint64_t asset_id,
                                  uint64_t frame, uint64_t fence)
{
    if (!m) return ZHOTLOAD_ERR_NULL;
    zhotload_status ready = zhl_mutable(m);
    if (ready != ZHOTLOAD_OK) return ready;
    if (m->tx_active) return ZHOTLOAD_ERR_STATE;
    if (frame <= m->current_frame) return ZHOTLOAD_ERR_INVALID;
    if (fence <= m->issued_fence) return ZHOTLOAD_ERR_FENCE;
    size_t slot_index = zhl_find_slot(m, asset_id);
    if (slot_index == ZHOTLOAD_NONE) return ZHOTLOAD_ERR_NOT_FOUND;
    zhotload_slot *slot = &m->slots[slot_index];
    if (slot->previous_revision == ZHOTLOAD_NONE) return ZHOTLOAD_ERR_STATE;
    if (slot->generation == UINT32_MAX) return ZHOTLOAD_ERR_OVERFLOW;
    zhotload_revision *rejected = &m->revisions[slot->active_revision];
    zhotload_revision *restored = &m->revisions[slot->previous_revision];
    rejected->state = ZHOTLOAD_REV_RETIRING;
    rejected->retired_at_frame = frame;
    rejected->retire_fence = fence;
    restored->state = ZHOTLOAD_REV_ACTIVE;
    restored->retired_at_frame = 0;
    restored->retire_fence = 0;
    slot->active_revision = slot->previous_revision;
    slot->previous_revision = ZHOTLOAD_NONE;
    ++slot->generation;
    m->current_frame = frame;
    m->issued_fence = fence;
    return ZHOTLOAD_OK;
}

static zhotload_status add_reference(zhotload *m, uint64_t asset_id,
                                     uint32_t generation, zhotload_handle *out,
                                     bool pin)
{
    if (!m || !out) return ZHOTLOAD_ERR_NULL;
    zhotload_status ready = zhl_mutable(m);
    if (ready != ZHOTLOAD_OK) return ready;
    if (zhl_aliased(m, out, sizeof(*out))) return ZHOTLOAD_ERR_ALIAS;
    size_t slot_index = zhl_find_slot(m, asset_id);
    if (slot_index == ZHOTLOAD_NONE) return ZHOTLOAD_ERR_NOT_FOUND;
    const zhotload_slot *slot = &m->slots[slot_index];
    if (!generation || slot->generation != generation) return ZHOTLOAD_ERR_STALE;
    size_t index = slot->active_revision;
    zhotload_revision *r = &m->revisions[index];
    uint32_t *count = pin ? &r->pin_count : &r->reader_count;
    if (*count == UINT32_MAX) return ZHOTLOAD_ERR_OVERFLOW;
    uint32_t *held = pin ? &r->pin_generation : &r->reader_generation;
    if (!*count) *held = generation;
    ++*count;
    *out = (zhotload_handle){
        .asset_id = asset_id, .revision_id = r->revision_id,
        .generation = *held, .revision_index = index,
        .kind = pin ? ZHOTLOAD_HANDLE_PIN : ZHOTLOAD_HANDLE_READER
    };
    return ZHOTLOAD_OK;
}

zhotload_status zhotload_acquire(zhotload *m, uint64_t asset_id,
                                 uint32_t generation, zhotload_handle *out)
{
    return add_reference(m, asset_id, generation, out, false);
}

zhotload_status zhotload_pin(zhotload *m, uint64_t asset_id,
                             uint32_t generation, zhotload_handle *out)
{
    return add_reference(m, asset_id, generation, out, true);
}

static zhotload_status remove_reference(zhotload *m, zhotload_handle *handle,
                                        zhotload_handle_kind kind)
{
    if (!m || !handle) return ZHOTLOAD_ERR_NULL;
    zhotload_status ready = zhl_mutable(m);
    if (ready != ZHOTLOAD_OK) return ready;
    if (zhl_aliased(m, handle, sizeof(*handle))) return ZHOTLOAD_ERR_ALIAS;
    if (handle->revision_index >= m->revision_capacity || !handle->generation)
        return ZHOTLOAD_ERR_INVALID;
    zhotload_revision *r = &m->revisions[handle->revision_index];
    if (handle->kind != kind)
        return ZHOTLOAD_ERR_INVALID;
    bool pin = kind == ZHOTLOAD_HANDLE_PIN;
    if (handle->generation != (pin ? r->pin_generation : r->reader_generation))
        return ZHOTLOAD_ERR_STALE;
    if (r->state == ZHOTLOAD_REV_EMPTY || r->asset_id != handle->asset_id ||
        r->revision_id != handle->revision_id) return ZHOTLOAD_ERR_STALE;
    uint32_t *count = pin ? &r->pin_count : &r->reader_count;
    if (!*count) return ZHOTLOAD_ERR_STATE;
    --*count;
    memset(handle, 0, sizeof(*handle));
    collect(m);
    return ZHOTLOAD_OK;
}

zhotload_status zhotload_release(zhotload *m, zhotload_handle *handle)
{
    return remove_reference(m, handle, ZHOTLOAD_HANDLE_READER);
}

zhotload_status zhotload_unpin(zhotload *m, zhotload_handle *handle)
{
    return remove_reference(m, handle, ZHOTLOAD_HANDLE_PIN);
}
