/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
/* Fixed-bucket spatial hash: 3D integer cell key -> uint32_t handle. */
#include "zquadtree/zquadtree.h"

#include <stddef.h>

#define ZQT_NIL UINT32_MAX

static uint64_t hash_avalanche(uint64_t x)
{
    x ^= x >> 33;
    x *= 0xff51afd7ed558ccdULL;
    x ^= x >> 33;
    x *= 0xc4ceb9fe1a85ec53ULL;
    x ^= x >> 33;
    return x;
}

/* Home bucket: each lane is scaled by an odd golden-ratio style constant so
 * small and negative coordinates spread over the whole table. */
static uint32_t hash_home(const struct zqt_spatial_hash *sh, int32_t cx, int32_t cy,
                          int32_t cz)
{
    uint64_t h = (uint64_t)(uint32_t)cx * 0x9e3779b97f4a7c15ULL;
    h ^= (uint64_t)(uint32_t)cy * 0xc2b2ae3d27d4eb4fULL;
    h ^= (uint64_t)(uint32_t)cz * 0x165667b19e3779f9ULL;
    return (uint32_t)hash_avalanche(h) & sh->mask;
}

static bool hash_ok(const struct zqt_spatial_hash *sh)
{
    return sh != NULL && sh->cells != NULL && sh->cap != 0 && sh->mask == sh->cap - 1;
}

enum zqt_status zqt_hash_init(struct zqt_spatial_hash *sh, struct zqt_cell *cells,
                              uint32_t cap)
{
    if (sh == NULL || cells == NULL || cap < ZQT_HASH_MIN_CAP || cap > (1U << 31)
        || (cap & (cap - 1)) != 0)
        return ZQT_ERR_ARG;
    sh->cells = cells;
    sh->cap = cap;
    sh->mask = cap - 1;
    sh->live = 0;
    sh->used = 0;
    sh->tombstones = 0;
    sh->max_used = (cap >> 3) * 7 + (((cap & 7) * 7) >> 3);
    for (uint32_t i = 0; i < cap; i++)
        cells[i] = (struct zqt_cell){ 0, 0, 0, 0, ZQT_SLOT_EMPTY };
    return ZQT_OK;
}

/* Linear probe from the home slot. Returns the slot holding the key, else
 * ZQT_NIL. *free_slot receives where an insert should land: the first
 * tombstone on the path, else the first empty slot; ZQT_NIL when neither
 * exists (only possible in a corrupted table). */
static uint32_t hash_probe(const struct zqt_spatial_hash *sh, int32_t cx, int32_t cy,
                           int32_t cz, uint32_t *free_slot)
{
    uint32_t slot = hash_home(sh, cx, cy, cz);
    *free_slot = ZQT_NIL;
    for (uint32_t steps = 0; steps < sh->cap; steps++) {
        const struct zqt_cell *c = &sh->cells[slot];
        if (c->state == ZQT_SLOT_EMPTY) {
            if (*free_slot == ZQT_NIL) *free_slot = slot;
            return ZQT_NIL;
        }
        if (c->state == ZQT_SLOT_TOMB) {
            if (*free_slot == ZQT_NIL) *free_slot = slot;
        } else if (c->cx == cx && c->cy == cy && c->cz == cz) {
            return slot;
        }
        slot = (slot + 1) & sh->mask;
    }
    return ZQT_NIL;
}

enum zqt_status zqt_hash_insert(struct zqt_spatial_hash *sh, int32_t cx, int32_t cy,
                                int32_t cz, uint32_t handle)
{
    uint32_t free_slot;
    uint32_t slot;
    if (!hash_ok(sh)) return ZQT_ERR_ARG;
    slot = hash_probe(sh, cx, cy, cz, &free_slot);
    if (slot != ZQT_NIL) return ZQT_ERR_STATE;
    if (free_slot == ZQT_NIL) return ZQT_ERR_CAPACITY;
    if (sh->cells[free_slot].state == ZQT_SLOT_TOMB) {
        sh->tombstones--;
    } else {
        if (sh->used >= sh->max_used) return ZQT_ERR_CAPACITY;
        sh->used++;
    }
    sh->cells[free_slot] = (struct zqt_cell){ cx, cy, cz, handle, ZQT_SLOT_FULL };
    sh->live++;
    return ZQT_OK;
}

enum zqt_status zqt_hash_find(const struct zqt_spatial_hash *sh, int32_t cx, int32_t cy,
                              int32_t cz, uint32_t *handle)
{
    uint32_t free_slot;
    uint32_t slot;
    if (!hash_ok(sh)) return ZQT_ERR_ARG;
    slot = hash_probe(sh, cx, cy, cz, &free_slot);
    if (slot == ZQT_NIL) return ZQT_ERR_ABSENT;
    if (handle != NULL) *handle = sh->cells[slot].handle;
    return ZQT_OK;
}

enum zqt_status zqt_hash_remove(struct zqt_spatial_hash *sh, int32_t cx, int32_t cy,
                                int32_t cz, uint32_t *handle)
{
    uint32_t free_slot;
    uint32_t slot;
    if (!hash_ok(sh)) return ZQT_ERR_ARG;
    slot = hash_probe(sh, cx, cy, cz, &free_slot);
    if (slot == ZQT_NIL) return ZQT_ERR_ABSENT;
    if (handle != NULL) *handle = sh->cells[slot].handle;
    sh->cells[slot].state = ZQT_SLOT_TOMB;
    sh->live--;
    sh->tombstones++;
    return ZQT_OK;
}

/* Turns the tombstone at hole into an empty slot without breaking probe
 * chains: the scan passes over empty slots, tombstones and keys whose chain
 * skips the hole, moves every other key back one step, and leaves the hole
 * at the first slot no key behind it needs. */
static void hash_fill_hole(struct zqt_spatial_hash *sh, uint32_t hole)
{
    uint32_t j = hole;
    for (uint32_t steps = 0; steps < sh->cap; steps++) {
        struct zqt_cell *cj;
        uint32_t home;
        j = (j + 1) & sh->mask;
        cj = &sh->cells[j];
        if (cj->state == ZQT_SLOT_EMPTY) break;
        if (cj->state == ZQT_SLOT_TOMB) continue; /* passable; keep looking */
        home = hash_home(sh, cj->cx, cj->cy, cj->cz);
        if (((j - home) & sh->mask) <= ((hole - home) & sh->mask)) continue; /* not in its chain */
        sh->cells[hole] = *cj;
        hole = j;
    }
    sh->cells[hole].state = ZQT_SLOT_EMPTY;
}

enum zqt_status zqt_hash_compact(struct zqt_spatial_hash *sh, uint32_t *reclaimed)
{
    uint32_t before;
    if (!hash_ok(sh)) return ZQT_ERR_ARG;
    before = sh->tombstones;
    for (uint32_t i = 0; i < sh->cap; i++) {
        if (sh->cells[i].state == ZQT_SLOT_TOMB) hash_fill_hole(sh, i);
    }
    sh->tombstones = 0;
    sh->used = sh->live;
    if (reclaimed != NULL) *reclaimed = before;
    return ZQT_OK;
}

enum zqt_status zqt_hash_clear(struct zqt_spatial_hash *sh)
{
    if (!hash_ok(sh)) return ZQT_ERR_ARG;
    for (uint32_t i = 0; i < sh->cap; i++)
        sh->cells[i] = (struct zqt_cell){ 0, 0, 0, 0, ZQT_SLOT_EMPTY };
    sh->live = 0;
    sh->used = 0;
    sh->tombstones = 0;
    return ZQT_OK;
}

enum zqt_status zqt_hash_next(const struct zqt_spatial_hash *sh, uint32_t *cursor,
                              struct zqt_cell *out)
{
    if (!hash_ok(sh) || cursor == NULL || out == NULL) return ZQT_ERR_ARG;
    while (*cursor < sh->cap) {
        uint32_t i = (*cursor)++;
        if (sh->cells[i].state == ZQT_SLOT_FULL) {
            *out = sh->cells[i];
            return ZQT_OK;
        }
    }
    return ZQT_END;
}
