/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zlivepatch/zlivepatch.h"
#include <string.h>
#define ZLP_WORLD_MARK UINT64_C(0x7a6c70576f726c64)
#define ZLP_TXN_MARK UINT64_C(0x7a6c7054786e3a31)
uint64_t zlp_digest(const void *data, size_t size)
{
    const unsigned char *bytes = data;
    uint64_t hash = UINT64_C(14695981039346656037);
    if (!data && size)
        return 0;
    for (size_t i = 0; i < size; ++i)
        hash = (hash ^ bytes[i]) * UINT64_C(1099511628211);
    return hash;
}
static bool overlaps(const void *a, size_t an, const void *b, size_t bn)
{
    if (!a || !b || !an || !bn)
        return false;
    const uintptr_t a_start = (uintptr_t)a, b_start = (uintptr_t)b;
    /* Reject ranges whose exclusive end cannot be represented. */
    if (an > UINTPTR_MAX - a_start || bn > UINTPTR_MAX - b_start)
        return true;
    const uintptr_t a_end = a_start + an, b_end = b_start + bn;
    return a_start < b_end && b_start < a_end;
}
static bool world_valid(const zlp_world *world)
{
    return world && world->marker == ZLP_WORLD_MARK && world->slots &&
           world->capacity && world->capacity <= UINT32_MAX &&
           world->capacity <= SIZE_MAX / sizeof *world->slots;
}
static bool world_alias(const zlp_world *world, const void *data, size_t size)
{
    return overlaps(data, size, world, sizeof *world) ||
           overlaps(data, size, world->slots,
                    world->capacity * sizeof *world->slots);
}
static zlp_handle make_handle(const zlp_world *world, const zlp_slot *slot)
{
    size_t index = (size_t)(slot - world->slots);
    return ((uint64_t)slot->generation << 32) | (uint32_t)(index + 1);
}
static const zlp_slot *find_active(const zlp_world *world, uint64_t key)
{
    for (size_t i = 0; i < world->capacity; ++i)
        if (world->slots[i].state == ZLP_SLOT_ACTIVE &&
            world->slots[i].key == key)
            return &world->slots[i];
    return NULL;
}
static const zlp_slot *resolve(const zlp_world *world, zlp_handle handle)
{
    uint32_t index = (uint32_t)handle;
    uint32_t generation = (uint32_t)(handle >> 32);
    if (!index || !generation || index > world->capacity)
        return NULL;
    const zlp_slot *slot = &world->slots[index - 1];
    if (slot->generation != generation ||
        (slot->state != ZLP_SLOT_ACTIVE && slot->state != ZLP_SLOT_RETIRED))
        return NULL;
    return slot;
}
static zlp_slot *resolve_mut(zlp_world *world, zlp_handle handle)
{
    const zlp_slot *slot = resolve(world, handle);
    return slot ? &world->slots[slot - world->slots] : NULL;
}
static zlp_view make_view(const zlp_world *world, const zlp_slot *slot)
{
    return (zlp_view){make_handle(world, slot), slot->key, slot->content_hash,
                      slot->data, slot->size, slot->schema};
}
bool zlp_init(zlp_world *world, zlp_slot *slots, size_t capacity)
{
    if (!world || !slots || !capacity || capacity > UINT32_MAX ||
        capacity > SIZE_MAX / sizeof *slots)
        return false;
    size_t bytes = capacity * sizeof *slots;
    if (overlaps(world, sizeof *world, slots, bytes))
        return false;
    memset(slots, 0, bytes);
    *world = (zlp_world){slots, capacity, 0, ZLP_WORLD_MARK};
    return true;
}
zlp_handle zlp_active(const zlp_world *world, uint64_t key)
{
    if (!world_valid(world) || !key)
        return 0;
    const zlp_slot *slot = find_active(world, key);
    return slot ? make_handle(world, slot) : 0;
}
bool zlp_get(const zlp_world *world, zlp_handle handle, zlp_view *out)
{
    if (!out || !world_valid(world) || world_alias(world, out, sizeof *out))
        return false;
    *out = (zlp_view){0};
    const zlp_slot *slot = resolve(world, handle);
    if (!slot)
        return false;
    *out = make_view(world, slot);
    return true;
}
bool zlp_pin(zlp_world *world, zlp_handle handle)
{
    if (!world_valid(world))
        return false;
    zlp_slot *slot = resolve_mut(world, handle);
    if (!slot || slot->state != ZLP_SLOT_ACTIVE || slot->pins == UINT32_MAX)
        return false;
    ++slot->pins;
    return true;
}
bool zlp_unpin(zlp_world *world, zlp_handle handle)
{
    if (!world_valid(world))
        return false;
    zlp_slot *slot = resolve_mut(world, handle);
    if (!slot || !slot->pins)
        return false;
    --slot->pins;
    if (slot->state == ZLP_SLOT_RETIRED && !slot->pins) {
        uint32_t generation = slot->generation;
        *slot = (zlp_slot){.generation = generation};
    }
    return true;
}
static bool txn_valid(const zlp_txn *txn)
{
    return txn && txn->marker == ZLP_TXN_MARK && world_valid(txn->world) &&
           txn->items && txn->capacity &&
           txn->capacity <= SIZE_MAX / sizeof *txn->items;
}
static zlp_result fail(zlp_txn *txn, zlp_result result)
{
    txn->state = ZLP_TXN_FAILED;
    txn->result = result;
    return result;
}
zlp_result zlp_begin(zlp_txn *txn, zlp_world *world, zlp_staged *items,
                     size_t capacity)
{
    if (!txn || !world_valid(world) || !items || !capacity ||
        capacity > SIZE_MAX / sizeof *items)
        return ZLP_ARGUMENT;
    size_t bytes = capacity * sizeof *items;
    if (overlaps(txn, sizeof *txn, world, sizeof *world) ||
        overlaps(txn, sizeof *txn, world->slots,
                 world->capacity * sizeof *world->slots) ||
        overlaps(items, bytes, world, sizeof *world) ||
        overlaps(items, bytes, world->slots,
                 world->capacity * sizeof *world->slots) ||
        overlaps(txn, sizeof *txn, items, bytes))
        return ZLP_ALIAS;
    *txn = (zlp_txn){world, items, capacity, 0, ZLP_TXN_OPEN, ZLP_OK,
                     ZLP_TXN_MARK};
    return ZLP_OK;
}
static bool candidate_valid(const zlp_candidate *candidate)
{
    if (!candidate || !candidate->key || !candidate->schema ||
        !candidate->validate || (!candidate->content && candidate->size))
        return false;
    if (!candidate->migrate &&
        (candidate->output || candidate->output_capacity))
        return false;
    return !candidate->migrate ||
           (candidate->output && candidate->output_capacity);
}
static bool txn_alias(const zlp_txn *txn, const void *data, size_t size)
{
    return world_alias(txn->world, data, size) ||
           overlaps(data, size, txn, sizeof *txn) ||
           overlaps(data, size, txn->items,
                    txn->capacity * sizeof *txn->items);
}
static bool pair_alias(const zlp_candidate *candidate,
                       const zlp_candidate *other)
{
    if (other->migrate && overlaps(candidate->content, candidate->size,
                                   other->output, other->output_capacity))
        return true;
    if (!candidate->migrate)
        return false;
    if (overlaps(candidate->output, candidate->output_capacity,
                 other->content, other->size))
        return true;
    return other->migrate &&
           overlaps(candidate->output, candidate->output_capacity,
                    other->output, other->output_capacity);
}
static bool candidate_alias(const zlp_txn *txn, const zlp_candidate *candidate)
{
    const void *output = candidate->output;
    size_t capacity = candidate->output_capacity;
    if (!candidate->migrate) {
        output = candidate->content;
        capacity = candidate->size;
    }
    if (txn_alias(txn, output, capacity) ||
        (candidate->migrate &&
         overlaps(output, capacity, candidate->content, candidate->size)))
        return true;
    for (size_t i = 0; candidate->migrate && i < txn->world->capacity; ++i) {
        const zlp_slot *slot = &txn->world->slots[i];
        if (slot->state != ZLP_SLOT_EMPTY &&
            overlaps(output, capacity, slot->data, slot->size))
            return true;
    }
    for (size_t i = 0; i < txn->count; ++i)
        if (pair_alias(candidate, &txn->items[i].candidate))
            return true;
    return false;
}
zlp_result zlp_stage(zlp_txn *txn, const zlp_candidate *candidate)
{
    if (!txn_valid(txn))
        return ZLP_STATE;
    if (txn->state != ZLP_TXN_OPEN)
        return ZLP_STATE;
    if (!candidate_valid(candidate))
        return fail(txn, ZLP_ARGUMENT);
    if (txn->count == txn->capacity)
        return fail(txn, ZLP_CAPACITY);
    for (size_t i = 0; i < txn->count; ++i)
        if (txn->items[i].candidate.key == candidate->key)
            return fail(txn, ZLP_DUPLICATE);
    if (candidate_alias(txn, candidate))
        return fail(txn, ZLP_ALIAS);
    txn->items[txn->count++] =
        (zlp_staged){.candidate = *candidate, .target = SIZE_MAX};
    return ZLP_OK;
}
static zlp_result migrate_one(zlp_txn *txn, zlp_staged *item,
                              const zlp_slot *old)
{
    zlp_candidate *candidate = &item->candidate;
    zlp_view old_view = old ? make_view(txn->world, old) : (zlp_view){0};
    size_t written = 0;
    if (!candidate->migrate(old ? &old_view : NULL, candidate->content,
                            candidate->size, candidate->schema,
                            candidate->output, candidate->output_capacity,
                            &written, candidate->context))
        return ZLP_MIGRATION;
    if (written > candidate->output_capacity)
        return ZLP_MIGRATION;
    item->view.data = candidate->output;
    item->view.size = written;
    return ZLP_OK;
}
static zlp_result prepare_one(zlp_txn *txn, zlp_staged *item)
{
    zlp_candidate *candidate = &item->candidate;
    const zlp_slot *old = find_active(txn->world, candidate->key);
    item->previous = old ? make_handle(txn->world, old) : 0;
    item->view = (zlp_view){0, candidate->key, candidate->content_hash,
                            candidate->content, candidate->size,
                            candidate->schema};
    if (old && candidate->schema != old->schema &&
        (old->schema == UINT32_MAX || candidate->schema != old->schema + 1))
        return ZLP_SCHEMA;
    if (old && candidate->schema != old->schema && !candidate->migrate)
        return ZLP_SCHEMA;
    if (candidate->migrate) {
        zlp_result result = migrate_one(txn, item, old);
        if (result != ZLP_OK)
            return result;
    }
    if (zlp_digest(item->view.data, item->view.size) != candidate->content_hash)
        return ZLP_HASH;
    return candidate->validate(&item->view, candidate->context) ?
           ZLP_OK : ZLP_VALIDATION;
}
static bool targeted(const zlp_txn *txn, size_t count, size_t index)
{
    for (size_t i = 0; i < count; ++i)
        if (txn->items[i].target == index)
            return true;
    return false;
}
static zlp_result plan_one(zlp_txn *txn, size_t index)
{
    zlp_staged *item = &txn->items[index];
    const zlp_slot *old = find_active(txn->world, item->candidate.key);
    item->target = SIZE_MAX;
    if (old && !old->pins)
        item->target = (size_t)(old - txn->world->slots);
    for (size_t i = 0; item->target == SIZE_MAX && i < txn->world->capacity; ++i)
        if (txn->world->slots[i].state == ZLP_SLOT_EMPTY &&
            !targeted(txn, index, i))
            item->target = i;
    if (item->target == SIZE_MAX)
        return ZLP_CAPACITY;
    if (txn->world->slots[item->target].generation == UINT32_MAX)
        return ZLP_OVERFLOW;
    return ZLP_OK;
}
static void apply_one(zlp_txn *txn, zlp_staged *item)
{
    zlp_slot *old = item->previous ? resolve_mut(txn->world, item->previous) : NULL;
    zlp_slot *slot = &txn->world->slots[item->target];
    uint32_t generation = slot->generation + 1;
    *slot = (zlp_slot){.key = item->view.key,
                       .content_hash = item->view.content_hash,
                       .data = item->view.data, .size = item->view.size,
                       .schema = item->view.schema, .generation = generation,
                       .state = ZLP_SLOT_ACTIVE};
    item->view.handle = make_handle(txn->world, slot);
    if (old && old != slot)
        old->state = ZLP_SLOT_RETIRED;
}
zlp_result zlp_commit(zlp_txn *txn)
{
    if (!txn_valid(txn) || txn->state != ZLP_TXN_OPEN || !txn->count)
        return ZLP_STATE;
    if (txn->world->frame == UINT64_MAX)
        return fail(txn, ZLP_OVERFLOW);
    for (size_t i = 0; i < txn->count; ++i) {
        zlp_result result = prepare_one(txn, &txn->items[i]);
        if (result != ZLP_OK)
            return fail(txn, result);
    }
    for (size_t i = 0; i < txn->count; ++i) {
        zlp_result result = plan_one(txn, i);
        if (result != ZLP_OK)
            return fail(txn, result);
    }
    for (size_t i = 0; i < txn->count; ++i)
        apply_one(txn, &txn->items[i]);
    ++txn->world->frame;
    txn->state = ZLP_TXN_COMMITTED;
    txn->result = ZLP_OK;
    return ZLP_OK;
}
zlp_result zlp_abort(zlp_txn *txn)
{
    if (!txn)
        return ZLP_ARGUMENT;
    if (txn->marker != ZLP_TXN_MARK)
        return ZLP_STATE;
    *txn = (zlp_txn){0};
    return ZLP_OK;
}
