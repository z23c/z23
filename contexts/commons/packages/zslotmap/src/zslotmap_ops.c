/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 * zslotmap: lookup, insert and erase.
 * See include/zslotmap/zslotmap.h for the contract. */

#include "zslotmap_internal.h"

#include <string.h>

uint32_t zslotmap_resolve(const zslotmap *m, zslotmap_handle handle)
{
    uint32_t index = zslotmap_handle_index(handle);
    uint32_t generation = zslotmap_handle_generation(handle);
    if (!m || index >= m->capacity || !(generation & 1u))
        return ZSLOTMAP_NONE;
    const zslotmap_slot *slot = zslotmap_slot_at(m, index);
    if (slot->generation != generation || slot->dense >= m->count)
        return ZSLOTMAP_NONE;
    /* The dense array must name this very handle: index and generation. */
    if (*zslotmap_dense_at(m, slot->dense) != handle)
        return ZSLOTMAP_NONE;
    return slot->dense;
}

zslotmap_handle zslotmap_insert(zslotmap *m, const void *value)
{
    if (!m || m->free_head == m->capacity)
        return ZSLOTMAP_HANDLE_NONE;
    if (m->value_size && !value)
        return ZSLOTMAP_HANDLE_NONE;
    if (value && zslotmap_ranges_overlap((uintptr_t)value, m->value_size,
                                         (uintptr_t)m->storage,
                                         m->storage_bytes))
        return ZSLOTMAP_HANDLE_NONE;
    uint32_t index = m->free_head;
    zslotmap_slot *slot = zslotmap_slot_at(m, index);
    m->free_head = slot->dense;
    m->free_count--;
    slot->generation++; /* even to odd: the slot goes live, never wrapping */
    slot->dense = m->count;
    zslotmap_handle handle = zslotmap_make_handle(index, slot->generation);
    *zslotmap_dense_at(m, m->count) = handle;
    if (m->value_size)
        memcpy(zslotmap_value_at(m, m->count), value, m->value_size);
    m->count++;
    return handle;
}

void *zslotmap_get(const zslotmap *m, zslotmap_handle handle)
{
    uint32_t position = zslotmap_resolve(m, handle);
    return position == ZSLOTMAP_NONE ? NULL : zslotmap_value_at(m, position);
}

bool zslotmap_contains(const zslotmap *m, zslotmap_handle handle)
{
    return zslotmap_resolve(m, handle) != ZSLOTMAP_NONE;
}

/* Move the last dense entry into `position`, keeping the arrays packed. */
static void move_last(zslotmap *m, uint32_t position, uint32_t last)
{
    zslotmap_handle moved = *zslotmap_dense_at(m, last);
    *zslotmap_dense_at(m, position) = moved;
    zslotmap_slot_at(m, zslotmap_handle_index(moved))->dense = position;
    if (m->value_size)
        memmove(zslotmap_value_at(m, position),
                zslotmap_value_at(m, last), m->value_size);
}

void zslotmap_release(zslotmap *m, uint32_t index, uint32_t generation)
{
    zslotmap_slot *slot = zslotmap_slot_at(m, index);
    if (generation == UINT32_MAX) {
        /* The last generation: the slot leaves the free list for good. */
        slot->dense = ZSLOTMAP_RETIRED;
        m->retired++;
        return;
    }
    slot->generation = generation + 1u; /* odd to even: free again */
    slot->dense = m->free_head;
    m->free_head = index;
    m->free_count++;
}

bool zslotmap_erase(zslotmap *m, zslotmap_handle handle)
{
    uint32_t position = zslotmap_resolve(m, handle);
    if (position == ZSLOTMAP_NONE)
        return false;
    uint32_t last = m->count - 1u;
    if (position != last)
        move_last(m, position, last);
    m->count = last;
    zslotmap_release(m, zslotmap_handle_index(handle),
                     zslotmap_handle_generation(handle));
    return true;
}
