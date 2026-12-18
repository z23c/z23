/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZQUADTREE_H
#define ZQUADTREE_H

#include <stdint.h>

/*
 * zquadtree: bounded spatial indices and eviction metadata.
 *
 * Every structure lives in caller-owned storage; nothing allocates. A slot
 * index of UINT32_MAX means "none". Output parameters are written only when
 * the call returns ZQT_OK and are left untouched otherwise; the one exception
 * is *out_count of a query, which reports the required size when the caller's
 * buffer is too small.
 */

enum zqt_status {
    ZQT_OK = 0,           /* success */
    ZQT_END = 1,          /* iteration finished; not an error */
    ZQT_ERR_ARG = 2,      /* NULL pointer, zero capacity, malformed box or span */
    ZQT_ERR_RANGE = 3,    /* tile outside its grid, lod limit, bad victim index */
    ZQT_ERR_ABSENT = 4,   /* no resident tile, key, span or asset with that id */
    ZQT_ERR_STATE = 5,    /* duplicate key, already split or leaf, pin underflow, stale or pinned victim */
    ZQT_ERR_CAPACITY = 6, /* storage or load-factor cap reached; output too small */
    ZQT_ERR_BUDGET = 7    /* residents cannot free enough bytes */
};

enum { ZQT_MAX_LOD = 30 };      /* finest tile grid: 2^30 tiles per axis */
enum { ZQT_HASH_MIN_CAP = 2 };  /* smallest spatial hash table */
enum { ZQT_PIN_MAX = 2147483647 }; /* pin_count saturates here */

struct zqt_aabb {
    double min_x, min_y;
    double max_x, max_y;
};

/* False for NULL, any non-finite edge, min > max on either axis, or a
 * non-finite extent. A point or segment (min == max) is valid. */
bool zqt_aabb_valid(const struct zqt_aabb *box);

/* Closed-box test: touching edges overlap. */
bool zqt_aabb_overlaps(const struct zqt_aabb *a, const struct zqt_aabb *b);

/* ---- Terrain quadtree tile index ------------------------------------- */

enum zqt_dir { ZQT_DIR_N = 0, ZQT_DIR_E = 1, ZQT_DIR_S = 2, ZQT_DIR_W = 3 };

struct zqt_tile {                /* 2^lod x 2^lod grid; tx grows east, ty north */
    uint32_t lod;
    uint32_t tx;
    uint32_t ty;
};

struct zqt_tile_node {           /* one slot of the caller-owned node array */
    uint32_t parent;             /* parent slot; next free slot while unused */
    uint32_t child[4];           /* SW, SE, NW, NE; UINT32_MAX when absent */
    uint32_t tx, ty;
    uint8_t lod;
};

struct zqt_quad_index {
    struct zqt_aabb world;       /* exact bounds of the root tile */
    struct zqt_tile_node *nodes; /* node_cap slots; slot 0 is the root */
    uint32_t node_cap;
    uint32_t node_count;         /* resident tiles */
    uint32_t free_head;          /* free list head; UINT32_MAX when full */
    uint8_t max_lod;             /* finest splittable level, <= ZQT_MAX_LOD */
};

/* The root covers world, which needs positive width and height. */
enum zqt_status zqt_quad_init(struct zqt_quad_index *qi, struct zqt_aabb world,
                              uint8_t max_lod, struct zqt_tile_node *nodes,
                              uint32_t node_cap);
/* Adds the four children of a resident leaf: ZQT_ERR_STATE when already
 * split, ZQT_ERR_RANGE at max_lod, ZQT_ERR_CAPACITY without four free slots. */
enum zqt_status zqt_quad_split(struct zqt_quad_index *qi, struct zqt_tile t);
/* Drops every descendant, turning the tile back into a leaf. */
enum zqt_status zqt_quad_merge(struct zqt_quad_index *qi, struct zqt_tile t);
/* Slot of that exact tile, or UINT32_MAX when it is not resident. */
uint32_t zqt_quad_find(const struct zqt_quad_index *qi, struct zqt_tile t);
/* Slot of the resident leaf covering t (t itself, else its nearest leaf). */
uint32_t zqt_quad_cover(const struct zqt_quad_index *qi, struct zqt_tile t);
/* World-space bounds of any in-grid tile, resident or not. */
enum zqt_status zqt_quad_bounds(const struct zqt_quad_index *qi, struct zqt_tile t,
                                struct zqt_aabb *out);
/* Same-lod neighbour in a compass direction. No wrap: ZQT_ERR_RANGE when it
 * would leave the 2^lod x 2^lod grid. */
enum zqt_status zqt_quad_neighbor(const struct zqt_quad_index *qi, struct zqt_tile t,
                                  enum zqt_dir dir, struct zqt_tile *out);
/* Resident leaf tiles overlapping area (closed boxes), root-first depth-first
 * order. With out == NULL and out_cap == 0 only *out_count is produced. */
enum zqt_status zqt_quad_query(const struct zqt_quad_index *qi, struct zqt_aabb area,
                               struct zqt_tile *out, uint32_t out_cap,
                               uint32_t *out_count);

/* ---- Fixed-bucket spatial hash --------------------------------------- */

enum zqt_slot_state { ZQT_SLOT_EMPTY = 0, ZQT_SLOT_FULL = 1, ZQT_SLOT_TOMB = 2 };

struct zqt_cell {
    int32_t cx, cy, cz;          /* 3D integer cell key */
    uint32_t handle;             /* caller value stored with the key */
    uint8_t state;               /* enum zqt_slot_state */
};

struct zqt_spatial_hash {
    struct zqt_cell *cells;      /* cap slots, fixed for the table's life */
    uint32_t cap;                /* power of two */
    uint32_t mask;               /* cap - 1 */
    uint32_t live;               /* occupied slots */
    uint32_t used;               /* occupied + tombstone slots */
    uint32_t tombstones;
    uint32_t max_used;           /* load-factor cap: 7/8 of cap, rounded down */
};

/* cap must be a power of two in [ZQT_HASH_MIN_CAP, 2^31]. */
enum zqt_status zqt_hash_init(struct zqt_spatial_hash *sh, struct zqt_cell *cells,
                              uint32_t cap);
/* ZQT_ERR_STATE for a duplicate key. ZQT_ERR_CAPACITY when the insert would
 * push used past max_used (compact, then retry). A tombstone on the probe
 * path is reused and never counts against the cap. */
enum zqt_status zqt_hash_insert(struct zqt_spatial_hash *sh, int32_t cx, int32_t cy,
                                int32_t cz, uint32_t handle);
/* handle may be NULL to test presence only. */
enum zqt_status zqt_hash_find(const struct zqt_spatial_hash *sh, int32_t cx, int32_t cy,
                              int32_t cz, uint32_t *handle);
/* Leaves a tombstone so probes still reach keys stored behind it. */
enum zqt_status zqt_hash_remove(struct zqt_spatial_hash *sh, int32_t cx, int32_t cy,
                                int32_t cz, uint32_t *handle);
/* Removes every tombstone by shifting keys back toward their home slot.
 * reclaimed may be NULL. */
enum zqt_status zqt_hash_compact(struct zqt_spatial_hash *sh, uint32_t *reclaimed);
enum zqt_status zqt_hash_clear(struct zqt_spatial_hash *sh);
/* Deterministic slot-order iteration. Start with *cursor = 0; each call copies
 * the next occupied cell and advances the cursor. Returns ZQT_END when done. */
enum zqt_status zqt_hash_next(const struct zqt_spatial_hash *sh, uint32_t *cursor,
                              struct zqt_cell *out);

/* ---- 1D interval tree ------------------------------------------------ */

struct zqt_it_node {
    double lo, hi;               /* closed span */
    double max_hi;               /* largest hi in this subtree */
    uint32_t handle;
    uint32_t prio;               /* heap priority; smaller sits higher */
    uint32_t left, right, parent;
};

struct zqt_interval_tree {
    struct zqt_it_node *nodes;   /* node_cap slots */
    uint32_t node_cap;
    uint32_t node_count;
    uint32_t root;
    uint32_t free_head;
};

/* Search tree ordered by the key (lo, hi, handle) and augmented with the
 * largest hi of each subtree. Priorities derived from the key keep it balanced
 * in expectation. Every operation is iterative, so stack use is constant. */
enum zqt_status zqt_it_init(struct zqt_interval_tree *it, struct zqt_it_node *nodes,
                            uint32_t node_cap);
/* lo and hi must be finite with lo <= hi. */
enum zqt_status zqt_it_insert(struct zqt_interval_tree *it, double lo, double hi,
                              uint32_t handle);
enum zqt_status zqt_it_remove(struct zqt_interval_tree *it, double lo, double hi,
                              uint32_t handle);
/* Handles of spans overlapping the closed query [a, b], tree pre-order. A
 * stabbing query for x passes a == b == x. */
enum zqt_status zqt_it_query(const struct zqt_interval_tree *it, double a, double b,
                             uint32_t *out, uint32_t out_cap, uint32_t *out_count);

/* ---- Bounded LRU + pin eviction metadata ----------------------------- */

struct zqt_evict_entry {
    uint64_t asset_id;
    uint64_t byte_size;
    uint64_t last_used_tick;
    uint32_t pin_count;          /* > 0 keeps the asset resident */
    uint8_t priority_tier;       /* 0 is evicted first; larger survives longer */
};

struct zqt_evict_tracker {
    struct zqt_evict_entry *entries; /* resident entries, entries[0..count) */
    uint32_t cap;
    uint32_t count;
    uint64_t max_budget_bytes;
    uint64_t used_bytes;         /* sum of byte_size */
    uint64_t tick;               /* monotonic clock behind last_used_tick */
    uint64_t generation;         /* advances on every successful mutation */
};

enum zqt_status zqt_evict_init(struct zqt_evict_tracker *tr,
                               struct zqt_evict_entry *entries, uint32_t cap,
                               uint64_t max_budget_bytes);
/* Admits an asset when used_bytes + byte_size <= max_budget_bytes; select and
 * commit victims first when it does not fit. */
enum zqt_status zqt_evict_insert(struct zqt_evict_tracker *tr, uint64_t asset_id,
                                 uint64_t byte_size, uint8_t priority_tier);
enum zqt_status zqt_evict_find(const struct zqt_evict_tracker *tr, uint64_t asset_id,
                               struct zqt_evict_entry *out);
/* Marks the asset most recently used. */
enum zqt_status zqt_evict_touch(struct zqt_evict_tracker *tr, uint64_t asset_id);
enum zqt_status zqt_evict_pin(struct zqt_evict_tracker *tr, uint64_t asset_id);
/* ZQT_ERR_STATE when the asset is not pinned. */
enum zqt_status zqt_evict_unpin(struct zqt_evict_tracker *tr, uint64_t asset_id);
enum zqt_status zqt_evict_remove(struct zqt_evict_tracker *tr, uint64_t asset_id);
/* Victim indices into tr->entries, in eviction order: unpinned, non-empty
 * entries by lowest priority_tier, then oldest last_used_tick, then lowest
 * asset_id, stopping at the first victim after which used_bytes +
 * needed_bytes fits the budget. ZQT_ERR_BUDGET when needed_bytes exceeds the
 * budget or the pinned residents leave too little to free. ZQT_ERR_CAPACITY
 * when out_cap is too small (tr->cap slots always suffice). *out_generation
 * receives the token to pass to zqt_evict_commit. */
enum zqt_status zqt_evict_select(struct zqt_evict_tracker *tr, uint64_t needed_bytes,
                                 uint32_t *out, uint32_t out_cap, uint32_t *out_count,
                                 uint64_t *out_generation);
/* Removes victims selected by zqt_evict_select, freeing their bytes. All or
 * nothing: ZQT_ERR_RANGE for an index past the residents; ZQT_ERR_STATE when
 * the tracker changed since the select that issued generation (insert, touch,
 * pin, unpin, remove or commit) or a victim is pinned. A token is only valid
 * for the tracker that issued it, until that tracker is initialized again. */
enum zqt_status zqt_evict_commit(struct zqt_evict_tracker *tr, const uint32_t *victims,
                                 uint32_t count, uint64_t generation);

/* Order-independent 64-bit digest of the resident set. Each entry is hashed
 * as five little-endian 64-bit words (asset_id, byte_size, last_used_tick,
 * pin_count, priority_tier) with a prime-offset byte hash; the per-entry
 * hashes are summed and xored, folded with the entry count, offset by a
 * fixed constant and avalanched. An empty tracker digests to
 * 0x9ca066f1a4ab2eea. Returns 0 for a NULL tracker. */
uint64_t zqt_digest(const struct zqt_evict_tracker *tr);

#endif
