/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 * zslotmap private layout, shared by the src/ translation units. */
#ifndef ZSLOTMAP_INTERNAL_H
#define ZSLOTMAP_INTERNAL_H

#include "zslotmap/zslotmap.h"

/* Storage layout, in bytes from the buffer start:
 *   slots[capacity]   capacity x zslotmap_slot
 *   handles[capacity] capacity x zslotmap_handle
 *   alignment slack   0 .. 15
 *   values[capacity]  capacity x value_size
 */

/* A slot names the dense position of its live entry and, while free, the
 * next free slot: the free list is intrusive and costs no extra memory. */
typedef struct zslotmap_slot {
    uint32_t generation; /* even while free, odd while live */
    uint32_t dense;      /* live: dense position; free: next free slot, or
                            capacity at the end of the list; retired:
                            ZSLOTMAP_RETIRED */
} zslotmap_slot;

/* Bytes of one slot plus its dense handle. */
#define ZSLOTMAP_ENTRY_BYTES (sizeof(zslotmap_slot) + sizeof(zslotmap_handle))
/* dense marker of a retired slot. */
#define ZSLOTMAP_RETIRED UINT32_MAX
/* No dense position: count never exceeds ZSLOTMAP_MAX_CAPACITY. */
#define ZSLOTMAP_NONE UINT32_MAX

static_assert(sizeof(zslotmap_slot) == 8u, "a slot is two 32-bit words");
static_assert(sizeof(zslotmap_handle) == 8u, "a handle is 64 bits");

/* The low half of a handle is the index, the high half the generation. */
zslotmap_handle zslotmap_make_handle(uint32_t index, uint32_t generation);

zslotmap_slot *zslotmap_slot_at(const zslotmap *m, uint32_t index);
zslotmap_handle *zslotmap_dense_at(const zslotmap *m, uint32_t position);
void *zslotmap_value_at(const zslotmap *m, uint32_t position);

/* True when [a, a + an) and [b, b + bn) share a byte. Empty ranges never
 * overlap, and neither sum may wrap the address space. */
bool zslotmap_ranges_overlap(uintptr_t a, size_t an, uintptr_t b, size_t bn);

/* Dense position of a live handle, or ZSLOTMAP_NONE when it does not
 * resolve. */
uint32_t zslotmap_resolve(const zslotmap *m, zslotmap_handle handle);

/* Return a live slot to the free list, or retire it when its generation
 * is exhausted. */
void zslotmap_release(zslotmap *m, uint32_t index, uint32_t generation);

#endif /* ZSLOTMAP_INTERNAL_H */
