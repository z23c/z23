/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

#include <float.h>
#include <limits.h>
#include <math.h>
#include <string.h>

static_assert(CHAR_BIT == 8 && sizeof(double) == 8);
static_assert(DBL_MANT_DIG == 53 && DBL_MAX_EXP == 1024);

#define ZWE_MAGIC_VALUE UINT32_C(0x5a574531)

typedef struct {
    uintptr_t first;
    uintptr_t last;
} zwe_range;

static bool range_make(const void *ptr, size_t count, size_t width,
                       zwe_range *range)
{
    if (!ptr || !range || !count || !width || count > SIZE_MAX / width)
        return false;
    size_t bytes = count * width;
    uintptr_t first = (uintptr_t)ptr;
    if (first > UINTPTR_MAX - bytes)
        return false;
    range->first = first;
    range->last = first + bytes;
    return true;
}

static bool ranges_overlap(zwe_range a, zwe_range b)
{
    return a.first < b.last && b.first < a.last;
}

static bool init_ranges(const zwe_world *world, zwe_entity *entities,
                        uint32_t entity_cap, zwe_entity *staging,
                        zwe_change *staged, uint32_t transaction_cap,
                        zwe_change *changes, uint32_t change_cap,
                        zwe_journal_entry *journal, uint32_t journal_cap,
                        zwe_range ranges[6])
{
    return range_make(world, 1, sizeof *world, &ranges[0]) &&
        range_make(entities, entity_cap, sizeof *entities, &ranges[1]) &&
        range_make(staging, entity_cap, sizeof *staging, &ranges[2]) &&
        range_make(staged, transaction_cap, sizeof *staged, &ranges[3]) &&
        range_make(changes, change_cap, sizeof *changes, &ranges[4]) &&
        range_make(journal, journal_cap, sizeof *journal, &ranges[5]);
}

static bool ranges_disjoint(const zwe_range ranges[6])
{
    for (unsigned i = 0; i < 6; ++i) {
        for (unsigned j = i + 1; j < 6; ++j) {
            if (ranges_overlap(ranges[i], ranges[j]))
                return false;
        }
    }
    return true;
}

zwe_status zwe_world_init(zwe_world *world,
                          zwe_entity *entities, uint32_t entity_cap,
                          zwe_entity *staging,
                          zwe_change *staged, uint32_t transaction_cap,
                          zwe_change *changes, uint32_t change_cap,
                          zwe_journal_entry *journal, uint32_t journal_cap)
{
    if (!world || !entities || !staging || !staged || !changes || !journal)
        return ZWE_INVALID_ARGUMENT;
    if (!entity_cap || !transaction_cap || !change_cap || !journal_cap)
        return ZWE_CAPACITY;
    if (transaction_cap > change_cap)
        return ZWE_CAPACITY;
    zwe_range ranges[6];
    if (!init_ranges(world, entities, entity_cap, staging, staged,
                     transaction_cap, changes, change_cap, journal,
                     journal_cap, ranges))
        return ZWE_OVERFLOW;
    if (!ranges_disjoint(ranges))
        return ZWE_INVALID_ARGUMENT;
    memset(world, 0, sizeof *world);
    memset(entities, 0, (size_t)entity_cap * sizeof *entities);
    memset(staging, 0, (size_t)entity_cap * sizeof *staging);
    memset(staged, 0, (size_t)transaction_cap * sizeof *staged);
    memset(changes, 0, (size_t)change_cap * sizeof *changes);
    memset(journal, 0, (size_t)journal_cap * sizeof *journal);
    for (uint32_t i = 0; i < entity_cap; ++i)
        entities[i].generation = 1;
    memcpy(staging, entities, (size_t)entity_cap * sizeof *entities);
    world->entities = entities;
    world->staging = staging;
    world->staged_changes = staged;
    world->journal_changes = changes;
    world->journal = journal;
    world->entity_cap = entity_cap;
    world->transaction_cap = transaction_cap;
    world->journal_change_cap = change_cap;
    world->journal_cap = journal_cap;
    world->failed_op = ZWE_FAILED_OP_NONE;
    world->magic = ZWE_MAGIC_VALUE;
    return ZWE_OK;
}

static bool storage_ok(const zwe_world *w)
{
    return w && w->magic == ZWE_MAGIC_VALUE && w->entities && w->staging &&
        w->staged_changes && w->journal_changes && w->journal;
}

static bool capacities_ok(const zwe_world *w)
{
    return w->entity_cap && w->transaction_cap && w->journal_change_cap &&
        w->journal_cap && w->transaction_cap <= w->journal_change_cap &&
        w->tx_count <= w->transaction_cap;
}

bool zwe_runtime_ok(const zwe_world *w)
{
    return storage_ok(w) && capacities_ok(w) &&
        w->journal_head < w->journal_cap && w->journal_len <= w->journal_cap &&
        w->journal_pos <= w->journal_len &&
        w->change_head < w->journal_change_cap &&
        w->change_count <= w->journal_change_cap;
}

bool zwe_output_ok(const zwe_world *w, const void *output, size_t bytes)
{
    zwe_range out;
    if (!zwe_runtime_ok(w) || !range_make(output, 1, bytes, &out))
        return false;
    zwe_range ranges[6];
    if (!init_ranges(w, w->entities, w->entity_cap, w->staging,
                     w->staged_changes, w->transaction_cap, w->journal_changes,
                     w->journal_change_cap, w->journal, w->journal_cap, ranges))
        return false;
    for (unsigned i = 0; i < 6; ++i) {
        if (ranges_overlap(out, ranges[i]))
            return false;
    }
    return true;
}

uint32_t zwe_resolve(const zwe_entity *table, uint32_t cap, zwe_handle handle)
{
    uint32_t slot = (uint32_t)handle;
    uint32_t generation = (uint32_t)(handle >> 32);
    if (!handle || !table || slot >= cap || !generation)
        return cap;
    return table[slot].live && table[slot].generation == generation ? slot : cap;
}

zwe_handle zwe_handle_at(const zwe_entity *table, uint32_t slot)
{
    if (!table || !table[slot].live || !table[slot].generation)
        return ZWE_ROOT;
    return ((zwe_handle)table[slot].generation << 32) | slot;
}

zwe_transform zwe_transform_identity(void)
{
    zwe_transform result = {0};
    result.quaternion[3] = 1.0;
    result.scale[0] = result.scale[1] = result.scale[2] = 1.0;
    return result;
}

bool zwe_transform_valid(const zwe_transform *transform)
{
    if (!transform)
        return false;
    double norm = 0.0;
    for (unsigned i = 0; i < 3; ++i) {
        if (!isfinite(transform->position[i]) ||
            !isfinite(transform->scale[i]) || transform->scale[i] <= 0.0)
            return false;
    }
    for (unsigned i = 0; i < 4; ++i) {
        if (!isfinite(transform->quaternion[i]))
            return false;
        norm += transform->quaternion[i] * transform->quaternion[i];
    }
    double delta = norm - 1.0;
    return isfinite(norm) && delta <= 1e-12 && delta >= -1e-12;
}

bool zwe_same_state(const zwe_entity *a, const zwe_entity *b)
{
    return a->parent == b->parent && a->tags == b->tags &&
        !memcmp(a->transform.position, b->transform.position,
                sizeof a->transform.position) &&
        !memcmp(a->transform.quaternion, b->transform.quaternion,
                sizeof a->transform.quaternion) &&
        !memcmp(a->transform.scale, b->transform.scale,
                sizeof a->transform.scale) &&
        !memcmp(a->asset.hash, b->asset.hash, sizeof a->asset.hash);
}

const zwe_entity *zwe_world_get(const zwe_world *world, zwe_handle entity)
{
    if (!zwe_runtime_ok(world))
        return NULL;
    uint32_t slot = zwe_resolve(world->entities, world->entity_cap, entity);
    return slot == world->entity_cap ? NULL : &world->entities[slot];
}

uint32_t zwe_world_entity_count(const zwe_world *world)
{
    if (!zwe_runtime_ok(world))
        return 0;
    uint32_t count = 0;
    for (uint32_t i = 0; i < world->entity_cap; ++i)
        count += world->entities[i].live ? 1u : 0u;
    return count;
}

static uint64_t fold(uint64_t hash, uint64_t value, unsigned bytes)
{
    for (unsigned i = 0; i < bytes; ++i) {
        hash = (hash ^ (value & 255u)) * UINT64_C(1099511628211);
        value >>= 8;
    }
    return hash;
}

static uint64_t fold_double(uint64_t hash, double value)
{
    uint64_t bits;
    memcpy(&bits, &value, sizeof bits);
    return fold(hash, bits, 8);
}

uint64_t zwe_table_digest(const zwe_entity *table, uint32_t cap)
{
    if (!table || !cap)
        return 0;
    uint64_t hash = UINT64_C(14695981039346656037);
    for (uint32_t i = 0; i < cap; ++i) {
        const zwe_entity *e = &table[i];
        if (!e->live)
            continue;
        hash = fold(hash, 1, 1);
        hash = fold(hash, i, 4);
        hash = fold(hash, e->generation, 4);
        hash = fold(hash, e->parent, 8);
        for (unsigned j = 0; j < 3; ++j)
            hash = fold_double(hash, e->transform.position[j]);
        for (unsigned j = 0; j < 4; ++j)
            hash = fold_double(hash, e->transform.quaternion[j]);
        for (unsigned j = 0; j < 3; ++j)
            hash = fold_double(hash, e->transform.scale[j]);
        for (unsigned j = 0; j < ZWE_ASSET_HASH_BYTES; ++j)
            hash = fold(hash, e->asset.hash[j], 1);
        hash = fold(hash, e->tags, 8);
    }
    return hash;
}

uint64_t zwe_world_digest(const zwe_world *world)
{
    return zwe_runtime_ok(world) ?
        zwe_table_digest(world->entities, world->entity_cap) : 0;
}

uint32_t zwe_mod_add(uint32_t value, uint32_t offset, uint32_t cap)
{
    return (uint32_t)(((uint64_t)value + offset) % cap);
}
