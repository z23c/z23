/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZRES_H
#define ZRES_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef uint64_t zres_handle; /* high to low: kind (16), generation (32), index (16) */
enum { ZRES_MAX_DEPS = 8 };
typedef enum { ZRES_EMPTY, ZRES_READY, ZRES_STALE, ZRES_RETIRED } zres_state;

typedef struct zres_slot zres_slot;
struct zres_slot {
    uint64_t key, hash, revision;
    size_t size;
    uint32_t generation, refs, pins;
    uint16_t kind_tag;
    zres_state state;
    zres_handle deps[ZRES_MAX_DEPS];
    zres_slot *older, *newer, *pending;
    bool visited;
};

typedef struct {
    zres_slot *slots, *oldest, *newest;
    size_t capacity, bytes, byte_budget;
} zres_store;

/* Keep storage stable. Only byte_budget may be changed directly by the caller. */
bool zres_init(zres_store *store, zres_slot *slots, size_t capacity, size_t byte_budget);
/* Zero signals failure. Insert creates a unique (kind_tag, key) with no holds. */
zres_handle zres_insert(zres_store *store, uint16_t kind_tag, uint64_t key,
                        uint64_t hash, size_t size);
zres_handle zres_find(const zres_store *store, uint16_t kind_tag, uint64_t key);
zres_handle zres_find_hash(const zres_store *store, uint16_t kind_tag, uint64_t hash);
const zres_slot *zres_get(const zres_store *store, zres_handle handle);

bool zres_acquire(zres_store *store, zres_handle handle);
bool zres_release(zres_store *store, zres_handle handle);
bool zres_pin(zres_store *store, zres_handle handle);
bool zres_unpin(zres_store *store, zres_handle handle);
/* Best effort. False if protected bytes still exceed the budget. */
bool zres_evict_to_budget(zres_store *store);
bool zres_add_dep(zres_store *store, zres_handle parent, zres_handle child);
bool zres_reload(zres_store *store, zres_handle handle, uint64_t new_hash, size_t new_size);

#endif
