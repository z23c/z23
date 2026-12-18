/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZCHUNKCACHE_H
#define ZCHUNKCACHE_H

#include <stddef.h>
#include <stdint.h>

#define ZCC_MAX_SLOTS 256
typedef uint8_t zcc_id[32];

enum zcc_status {
    ZCC_OK, ZCC_ERR_INVALID, ZCC_ERR_MISS, ZCC_ERR_OVERSIZE,
    ZCC_ERR_ALL_PINNED, ZCC_ERR_CAPACITY, ZCC_ERR_CONFLICT
};

struct zcc_slot {
    zcc_id chunk_id;
    size_t byte_len; /* Zero denotes an unused slot. */
    uint64_t last_tick, verified_epoch;
    bool pinned, is_private;
};

struct zcc_cache {
    uint8_t *slab;
    struct zcc_slot *slots;
    size_t count, stride;
    uint64_t tick;
};

struct zcc_plan {
    size_t hits, missing, bytes_saved;
};

/* Caller owns disjoint buffers. Counts above ZCC_MAX_SLOTS return
 * ZCC_ERR_CAPACITY. Keep cache fields and storage read-only between calls.
 * Flush private data before retiring or rebinding storage. */
enum zcc_status zcc_init(struct zcc_cache *c, uint8_t *slab, size_t slab_len,
                         struct zcc_slot *slots, size_t count, size_t stride);
enum zcc_status zcc_put(struct zcc_cache *c, const zcc_id id, const uint8_t *data,
                        size_t len, uint64_t epoch, bool pinned, bool is_private);
/* Borrowed until eviction or flush. Outputs reset on failure. */
enum zcc_status zcc_get(struct zcc_cache *c, const zcc_id id,
                        const uint8_t **data, size_t *len);
enum zcc_status zcc_pin(struct zcc_cache *c, const zcc_id id, bool pinned);
enum zcc_status zcc_evict_one(struct zcc_cache *c);
enum zcc_status zcc_flush_private(struct zcc_cache *c);

/* Input is the flattened dependency closure. Capacity is measured in IDs.
 * Hits / (hits + missing) is the exact hit fraction for a nonempty plan. */
enum zcc_status zcc_plan_prefetch(struct zcc_cache *c, const zcc_id *ids,
                                  size_t n, zcc_id *queue, size_t capacity,
                                  struct zcc_plan *plan);
#endif
