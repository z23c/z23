// SPDX-License-Identifier: Apache-2.0
#ifndef ZWORLDCRDT_H
#define ZWORLDCRDT_H

#include <stddef.h>
#include <stdint.h>

enum { ZCRDT_KEYS = 256, ZCRDT_PENDING = 128, ZCRDT_WRITERS = 8 };

typedef struct {
    uint64_t phys_ms, logical, peer_id;
} zcrdt_hlc;

typedef struct {
    uint64_t key, value;
    zcrdt_hlc reset, latest;
    uint64_t increments[ZCRDT_WRITERS];
    bool deleted;
} zcrdt_delta;

typedef struct {
    uint64_t peer_id, max_drift_ms;
    zcrdt_hlc clock, horizon;
    size_t count, pending_count;
    zcrdt_delta records[ZCRDT_KEYS];
    uint64_t pending[ZCRDT_PENDING];
} zcrdt_state;

typedef enum {
    ZCRDT_OK, ZCRDT_INVALID, ZCRDT_DRIFT, ZCRDT_OVERFLOW,
    ZCRDT_FULL, ZCRDT_BACKPRESSURE, ZCRDT_EXPIRED
} zcrdt_status;

// Initialize fresh storage with a nonzero, unique peer id.
zcrdt_status zcrdt_init(zcrdt_state *s, uint64_t peer_id, uint64_t max_drift_ms);
int zcrdt_hlc_cmp(zcrdt_hlc a, zcrdt_hlc b);
zcrdt_status zcrdt_tick(zcrdt_state *s, uint64_t now_ms);
// Returned views include tombstones and expire on mutation.
const zcrdt_delta *zcrdt_find(const zcrdt_state *s, uint64_t key);
zcrdt_status zcrdt_put(zcrdt_state *s, uint64_t key, uint64_t value, uint64_t now_ms);
zcrdt_status zcrdt_delete(zcrdt_state *s, uint64_t key, uint64_t now_ms);
// Positive increments on a live generation, by peers 1..ZCRDT_WRITERS.
zcrdt_status zcrdt_add(zcrdt_state *s, uint64_t key, uint64_t amount, uint64_t now_ms);
zcrdt_status zcrdt_total(const zcrdt_delta *d, uint64_t *out);
zcrdt_status zcrdt_merge_delta(zcrdt_state *s, const zcrdt_delta *d, uint64_t now_ms);
// Provide ZCRDT_KEYS disjoint output slots. Zero since selects a full snapshot.
size_t zcrdt_diff_since(const zcrdt_state *s, zcrdt_hlc since, zcrdt_delta *out);
// Transfers up to capacity pending entries to disjoint caller storage.
size_t zcrdt_drain(zcrdt_state *s, zcrdt_delta *out, size_t capacity);
// Requires a globally acknowledged, closed prefix and an empty journal.
zcrdt_status zcrdt_compact_epoch(zcrdt_state *s, zcrdt_hlc through);
// Replace from a trusted sorted checkpoint. Verify before changing local state.
zcrdt_status zcrdt_restore(zcrdt_state *s, zcrdt_hlc horizon, const zcrdt_delta *records,
                           size_t count, uint64_t digest, uint64_t now_ms);
uint64_t zcrdt_state_digest(const zcrdt_state *s);

#endif
