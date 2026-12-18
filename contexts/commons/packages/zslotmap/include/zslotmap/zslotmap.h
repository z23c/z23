/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZSLOTMAP_H
#define ZSLOTMAP_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * zslotmap: a dense generational resource slot map over caller storage.
 *
 * The caller owns every byte. The map allocates nothing: it carves one
 * caller-provided buffer into three arrays of `capacity` elements.
 *
 *   slots    { generation, dense position }   indexed by handle index
 *   handles  zslotmap_handle                  packed, positions 0 .. count
 *   values   value_size bytes                 packed, positions 0 .. count
 *
 * A handle carries a 32-bit slot index in its low half and a 32-bit
 * generation in its high half. Lookup is two dependent loads: the slot
 * names the dense position, and the handle stored there must equal the
 * handle being resolved. Insert appends; erase moves the last dense entry
 * into the hole. Both are constant time, and the free list threads
 * through the slots themselves. Iteration walks handles[0 .. count) and
 * values[0 .. count) linearly, with no holes and no indirection.
 *
 * Generations. A free slot holds an even generation and a live slot an
 * odd one, so generation 0 is never live and ZSLOTMAP_HANDLE_NONE never
 * resolves. Erasing advances the generation, and a handle from an earlier
 * occupant of the same slot then misses: the same index cannot stand in
 * for the old entry. A slot whose generation has reached UINT32_MAX is
 * retired when erased. It leaves the free list for good, so its last
 * handle can never resolve again either.
 *
 * zslotmap is a caller-allocated value type. Its storage buffer must be
 * 8-byte aligned and must not overlap the zslotmap object. Operations are
 * not synchronized.
 */

typedef uint64_t zslotmap_handle;

/* The never-valid handle: index 0 with generation 0. */
#define ZSLOTMAP_HANDLE_NONE UINT64_C(0)

/* Largest capacity zslotmap_storage_bytes() plans for. */
#define ZSLOTMAP_MAX_CAPACITY (UINT32_MAX - UINT32_C(1))

typedef struct zslotmap zslotmap;

/* Value type owned by the caller. Fields are diagnostics; use the accessors. */
struct zslotmap {
    unsigned char *storage;    /* caller buffer */
    size_t storage_bytes;      /* its length */
    size_t value_offset;       /* byte offset of values[0] within storage */
    uint32_t capacity;         /* slots the buffer holds */
    uint32_t count;            /* live entries: the dense length */
    uint32_t free_head;        /* first free slot; capacity when none */
    uint32_t free_count;       /* slots on the free list */
    uint32_t retired;          /* generation-exhausted slots */
    uint32_t value_size;       /* bytes per value */
    uint32_t generation_floor; /* even generation fresh slots start from */
};

/* Bytes that hold at least `capacity` entries of `value_size` bytes on any
 * 8-byte-aligned buffer. 0 when capacity is 0, exceeds
 * ZSLOTMAP_MAX_CAPACITY, or the size would overflow size_t. */
size_t zslotmap_storage_bytes(uint32_t capacity, size_t value_size);

/* Bind the map to storage[0 .. storage_bytes) holding values of
 * value_size bytes. A value_size of 0 gives handle-only entries. False,
 * touching neither the map nor the buffer, when an argument is NULL, the
 * buffer is not 8-byte aligned, overlaps the zslotmap object, wraps the
 * address space, or holds fewer than one entry. Fresh slots start from
 * generation 0. */
bool zslotmap_init(zslotmap *m, void *storage, size_t storage_bytes,
                   size_t value_size);

/* zslotmap_init with fresh slots starting from the even generation
 * `generation_floor`; an odd floor is rejected. Raising the floor when a
 * buffer is rebound keeps the handles of the previous binding stale. */
bool zslotmap_init_at_generation(zslotmap *m, void *storage,
                                 size_t storage_bytes, size_t value_size,
                                 uint32_t generation_floor);

/* Append value_size bytes from `value` and return the new handle. A NULL
 * value is allowed only when value_size is 0. Returns
 * ZSLOTMAP_HANDLE_NONE, changing nothing, when the map is NULL, no slot is
 * free: all are live or retired. Also when `value` points into the map's
 * storage. */
zslotmap_handle zslotmap_insert(zslotmap *m, const void *value);

/* The live value named by `handle`, or NULL when the handle is NONE, was
 * never issued, is stale or is out of range. The map is not modified; the
 * returned value may be written through. */
void *zslotmap_get(const zslotmap *m, zslotmap_handle handle);
bool zslotmap_contains(const zslotmap *m, zslotmap_handle handle);

/* Erase the live entry named by `handle`. The last dense entry moves into
 * its position. False, changing nothing, for a stale or invalid handle, so
 * a double erase is a miss. */
bool zslotmap_erase(zslotmap *m, zslotmap_handle handle);

uint32_t zslotmap_capacity(const zslotmap *m); /* 0 when m is NULL */
uint32_t zslotmap_count(const zslotmap *m);    /* live entries */
uint32_t zslotmap_free(const zslotmap *m);     /* slots on the free list */
uint32_t zslotmap_retired(const zslotmap *m);  /* generation-exhausted slots */
/* True when no slot is on the free list: every slot is live or retired. */
bool zslotmap_full(const zslotmap *m);
size_t zslotmap_value_size(const zslotmap *m);

/* The packed dense arrays. Handles and values at the same position belong
 * to the same entry; values are value_size bytes apart. Positions up to
 * count are valid until the next insert or erase. NULL when m is NULL. */
const zslotmap_handle *zslotmap_dense_handles(const zslotmap *m);
const void *zslotmap_dense_values(const zslotmap *m);

/* Visit entries in dense order. Returns the number visited. The callback
 * must not insert into or erase from the map. */
typedef void (*zslotmap_visit_fn)(zslotmap_handle handle, void *value,
                                  void *ctx);
uint32_t zslotmap_each(const zslotmap *m, zslotmap_visit_fn fn, void *ctx);

/* FNV-1a-64 over the dense entries, each handle in fixed little-endian
 * byte order followed by its value bytes: a content fingerprint that does
 * not depend on host byte order, addresses or capacity. */
uint64_t zslotmap_digest(const zslotmap *m);

uint32_t zslotmap_handle_index(zslotmap_handle handle);
uint32_t zslotmap_handle_generation(zslotmap_handle handle);

#ifdef __cplusplus
}
#endif

#endif /* ZSLOTMAP_H */
