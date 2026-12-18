/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 * zslotmap: sizing, binding and read-only accessors.
 * See include/zslotmap/zslotmap.h for the contract. */

#include "zslotmap_internal.h"

/* Worst-case alignment slack before values[0] on an 8-byte-aligned buffer. */
#define ZSLOTMAP_SLACK 15u

/* Alignment a value of value_size bytes needs: the largest power of two, at
 * most 16, that divides the size. sizeof(T) is always a multiple of
 * _Alignof(T), so this is at least the alignment of any T of that size. */
static size_t value_alignment(size_t value_size)
{
    size_t alignment = 1;
    while (alignment < 16u && value_size && (value_size & alignment) == 0)
        alignment <<= 1;
    return alignment;
}

/* Entries the buffer holds, 0 when it holds none. *slack receives the
 * alignment bytes skipped before values[0]. */
static size_t fit_capacity(uintptr_t base, size_t bytes, size_t value_size,
                           size_t *slack)
{
    if (value_size > SIZE_MAX - ZSLOTMAP_ENTRY_BYTES)
        return 0;
    size_t alignment = value_alignment(value_size);
    *slack = (alignment - base % alignment) % alignment;
    if (bytes < *slack)
        return 0;
    size_t room = bytes - *slack;
    size_t capacity = room / (ZSLOTMAP_ENTRY_BYTES + value_size);
    if (capacity > ZSLOTMAP_MAX_CAPACITY)
        return 0;
    return capacity;
}

size_t zslotmap_storage_bytes(uint32_t capacity, size_t value_size)
{
    if (!capacity || capacity > ZSLOTMAP_MAX_CAPACITY || value_size > UINT32_MAX)
        return 0;
    if (value_size > SIZE_MAX - ZSLOTMAP_ENTRY_BYTES - ZSLOTMAP_SLACK)
        return 0;
    size_t stride = ZSLOTMAP_ENTRY_BYTES + value_size;
    if ((size_t)capacity > (SIZE_MAX - ZSLOTMAP_SLACK) / stride)
        return 0;
    return (size_t)capacity * stride + ZSLOTMAP_SLACK;
}

bool zslotmap_ranges_overlap(uintptr_t a, size_t an, uintptr_t b, size_t bn)
{
    if (!an || !bn)
        return false;
    /* Subtraction keeps both sums from wrapping: the lower start is known. */
    if (a <= b)
        return an > (size_t)(b - a);
    return bn > (size_t)(a - b);
}

bool zslotmap_init_at_generation(zslotmap *m, void *storage,
                                 size_t storage_bytes, size_t value_size,
                                 uint32_t generation_floor)
{
    if (!m || !storage || (generation_floor & 1u) || value_size > UINT32_MAX)
        return false;
    uintptr_t base = (uintptr_t)storage;
    /* The dense handle array holds 64-bit values at full alignment. */
    if (base % _Alignof(uint64_t) || base > UINTPTR_MAX - storage_bytes)
        return false;
    if (zslotmap_ranges_overlap((uintptr_t)m, sizeof *m, base, storage_bytes))
        return false;
    size_t slack;
    size_t capacity = fit_capacity(base, storage_bytes, value_size, &slack);
    if (!capacity)
        return false;
    /* Nothing below can fail: every guard has run before the first write. */
    zslotmap_slot *slots = (zslotmap_slot *)storage;
    for (size_t index = 0; index < capacity; index++) {
        slots[index].generation = generation_floor;
        slots[index].dense = (uint32_t)(index + 1u); /* the last is capacity */
    }
    m->storage = storage;
    m->storage_bytes = storage_bytes;
    m->value_offset = capacity * ZSLOTMAP_ENTRY_BYTES + slack;
    m->capacity = (uint32_t)capacity;
    m->count = 0;
    m->free_head = 0;
    m->free_count = (uint32_t)capacity;
    m->retired = 0;
    m->value_size = (uint32_t)value_size;
    m->generation_floor = generation_floor;
    return true;
}

bool zslotmap_init(zslotmap *m, void *storage, size_t storage_bytes,
                   size_t value_size)
{
    return zslotmap_init_at_generation(m, storage, storage_bytes, value_size,
                                       0);
}

zslotmap_handle zslotmap_make_handle(uint32_t index, uint32_t generation)
{
    return ((uint64_t)generation << 32) | index;
}

uint32_t zslotmap_handle_index(zslotmap_handle handle)
{
    return (uint32_t)handle;
}

uint32_t zslotmap_handle_generation(zslotmap_handle handle)
{
    return (uint32_t)(handle >> 32);
}

zslotmap_slot *zslotmap_slot_at(const zslotmap *m, uint32_t index)
{
    return (zslotmap_slot *)(void *)(m->storage
                                     + (size_t)index * sizeof(zslotmap_slot));
}

zslotmap_handle *zslotmap_dense_at(const zslotmap *m, uint32_t position)
{
    unsigned char *handles =
        m->storage + (size_t)m->capacity * sizeof(zslotmap_slot);
    return (zslotmap_handle *)(void *)(handles
                                       + (size_t)position
                                             * sizeof(zslotmap_handle));
}

void *zslotmap_value_at(const zslotmap *m, uint32_t position)
{
    return m->storage + m->value_offset + (size_t)position * m->value_size;
}

uint32_t zslotmap_capacity(const zslotmap *m)
{
    return m ? m->capacity : 0;
}

uint32_t zslotmap_count(const zslotmap *m)
{
    return m ? m->count : 0;
}

uint32_t zslotmap_free(const zslotmap *m)
{
    return m ? m->free_count : 0;
}

uint32_t zslotmap_retired(const zslotmap *m)
{
    return m ? m->retired : 0;
}

bool zslotmap_full(const zslotmap *m)
{
    return !m || m->free_head == m->capacity;
}

size_t zslotmap_value_size(const zslotmap *m)
{
    return m ? m->value_size : 0;
}
