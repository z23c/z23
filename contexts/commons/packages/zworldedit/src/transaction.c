/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

#include <string.h>

static zwe_status create_entity(zwe_world *w, const zwe_op *op,
                                zwe_change *change)
{
    if (!zwe_transform_valid(&op->transform))
        return ZWE_INVALID_TRANSFORM;
    if (op->parent && zwe_resolve(w->staging, w->entity_cap, op->parent) ==
            w->entity_cap)
        return ZWE_STALE_HANDLE;
    uint32_t slot = 0;
    while (slot < w->entity_cap &&
           (w->staging[slot].live || !w->staging[slot].generation))
        ++slot;
    if (slot == w->entity_cap)
        return ZWE_CAPACITY;
    change->slot = slot;
    change->before = w->staging[slot];
    w->staging[slot].live = true;
    w->staging[slot].parent = op->parent;
    w->staging[slot].transform = op->transform;
    w->staging[slot].asset = op->asset;
    w->staging[slot].tags = op->tags;
    change->after = w->staging[slot];
    return ZWE_OK;
}

static zwe_status delete_entity(zwe_world *w, zwe_handle handle,
                                zwe_change *change)
{
    uint32_t slot = zwe_resolve(w->staging, w->entity_cap, handle);
    if (slot == w->entity_cap)
        return ZWE_STALE_HANDLE;
    for (uint32_t i = 0; i < w->entity_cap; ++i) {
        if (w->staging[i].live && w->staging[i].parent == handle)
            return ZWE_HAS_CHILDREN;
    }
    change->slot = slot;
    change->before = w->staging[slot];
    uint32_t generation = w->staging[slot].generation;
    memset(&w->staging[slot], 0, sizeof w->staging[slot]);
    w->staging[slot].generation = generation == UINT32_MAX ? 0 : generation + 1;
    change->after = w->staging[slot];
    return ZWE_OK;
}

static zwe_status set_transform(zwe_world *w, const zwe_op *op,
                                zwe_change *change)
{
    uint32_t slot = zwe_resolve(w->staging, w->entity_cap, op->entity);
    if (slot == w->entity_cap)
        return ZWE_STALE_HANDLE;
    if (!zwe_transform_valid(&op->transform))
        return ZWE_INVALID_TRANSFORM;
    change->slot = slot;
    change->before = w->staging[slot];
    w->staging[slot].transform = op->transform;
    change->after = w->staging[slot];
    return ZWE_OK;
}

static bool parent_chain_ok(const zwe_world *w, uint32_t child,
                            zwe_handle parent)
{
    uint32_t steps = 0;
    while (parent) {
        if (steps >= w->entity_cap)
            return false;
        uint32_t slot = zwe_resolve(w->staging, w->entity_cap, parent);
        if (slot == w->entity_cap || slot == child)
            return false;
        parent = w->staging[slot].parent;
        ++steps;
    }
    return true;
}

static zwe_status set_parent(zwe_world *w, const zwe_op *op,
                             zwe_change *change)
{
    uint32_t slot = zwe_resolve(w->staging, w->entity_cap, op->entity);
    if (slot == w->entity_cap)
        return ZWE_STALE_HANDLE;
    if (op->parent &&
        zwe_resolve(w->staging, w->entity_cap, op->parent) == w->entity_cap)
        return ZWE_STALE_HANDLE;
    if (!parent_chain_ok(w, slot, op->parent))
        return ZWE_PARENT_CYCLE;
    change->slot = slot;
    change->before = w->staging[slot];
    w->staging[slot].parent = op->parent;
    change->after = w->staging[slot];
    return ZWE_OK;
}

static zwe_status bind_asset(zwe_world *w, const zwe_op *op,
                             zwe_change *change)
{
    uint32_t slot = zwe_resolve(w->staging, w->entity_cap, op->entity);
    if (slot == w->entity_cap)
        return ZWE_STALE_HANDLE;
    change->slot = slot;
    change->before = w->staging[slot];
    w->staging[slot].asset = op->asset;
    change->after = w->staging[slot];
    return ZWE_OK;
}

static zwe_status set_tags(zwe_world *w, const zwe_op *op,
                           zwe_change *change)
{
    uint32_t slot = zwe_resolve(w->staging, w->entity_cap, op->entity);
    if (slot == w->entity_cap)
        return ZWE_STALE_HANDLE;
    change->slot = slot;
    change->before = w->staging[slot];
    w->staging[slot].tags = op->tags;
    change->after = w->staging[slot];
    return ZWE_OK;
}

static zwe_status apply(zwe_world *w, const zwe_op *op, zwe_change *change)
{
    switch (op->type) {
    case ZWE_CREATE:
        return create_entity(w, op, change);
    case ZWE_DELETE:
        return delete_entity(w, op->entity, change);
    case ZWE_SET_TRANSFORM:
        return set_transform(w, op, change);
    case ZWE_SET_PARENT:
        return set_parent(w, op, change);
    case ZWE_BIND_ASSET:
        return bind_asset(w, op, change);
    case ZWE_SET_TAGS:
        return set_tags(w, op, change);
    default:
        return ZWE_INVALID_ARGUMENT;
    }
}

static zwe_status fail(zwe_world *w, zwe_status status)
{
    if (w->tx_status == ZWE_OK) {
        w->tx_status = status;
        w->failed_op = w->tx_count;
    }
    return status;
}

zwe_status zwe_tx_begin(zwe_world *w)
{
    if (!zwe_runtime_ok(w))
        return ZWE_INVALID_ARGUMENT;
    if (w->tx_active)
        return ZWE_ACTIVE;
    memcpy(w->staging, w->entities, (size_t)w->entity_cap * sizeof *w->staging);
    memset(w->staged_changes, 0,
           (size_t)w->transaction_cap * sizeof *w->staged_changes);
    w->tx_count = 0;
    w->failed_op = ZWE_FAILED_OP_NONE;
    w->tx_status = ZWE_OK;
    w->tx_active = true;
    return ZWE_OK;
}

zwe_status zwe_tx_add(zwe_world *w, const zwe_op *op, zwe_handle *created)
{
    if (!zwe_runtime_ok(w) || !op)
        return ZWE_INVALID_ARGUMENT;
    zwe_op copy = *op;
    if (created && !zwe_output_ok(w, created, sizeof *created))
        return ZWE_INVALID_ARGUMENT;
    if (created)
        *created = ZWE_ROOT;
    if (!w->tx_active)
        return ZWE_NOT_ACTIVE;
    if (w->tx_status != ZWE_OK)
        return w->tx_status;
    if (w->tx_count == w->transaction_cap)
        return fail(w, ZWE_CAPACITY);
    zwe_change *change = &w->staged_changes[w->tx_count];
    zwe_status status = apply(w, &copy, change);
    if (status != ZWE_OK)
        return fail(w, status);
    ++w->tx_count;
    if (created && copy.type == ZWE_CREATE)
        *created = zwe_handle_at(w->staging, change->slot);
    return ZWE_OK;
}

static zwe_status build_preview(const zwe_world *w, zwe_preview *preview)
{
    *preview = (zwe_preview){0};
    preview->failed_op = w->failed_op;
    preview->before_digest = zwe_world_digest(w);
    if (!w->tx_active) {
        preview->status = ZWE_NOT_ACTIVE;
        return preview->status;
    }
    if (w->tx_status != ZWE_OK) {
        preview->status = w->tx_status;
        return preview->status;
    }
    for (uint32_t i = 0; i < w->entity_cap; ++i) {
        const zwe_entity *before = &w->entities[i];
        const zwe_entity *after = &w->staging[i];
        bool identity = before->generation == after->generation;
        if (before->live && (!after->live || !identity))
            ++preview->deleted;
        if (after->live && (!before->live || !identity))
            ++preview->created;
        if (before->live && after->live && identity &&
            !zwe_same_state(before, after))
            ++preview->modified;
    }
    preview->after_digest = zwe_table_digest(w->staging, w->entity_cap);
    preview->status = ZWE_OK;
    return ZWE_OK;
}

zwe_status zwe_tx_preview(const zwe_world *w, zwe_preview *preview)
{
    if (!zwe_runtime_ok(w) || !preview)
        return ZWE_INVALID_ARGUMENT;
    if (!zwe_output_ok(w, preview, sizeof *preview))
        return ZWE_INVALID_ARGUMENT;
    zwe_preview result;
    zwe_status status = build_preview(w, &result);
    *preview = result;
    return status;
}

zwe_status zwe_tx_commit(zwe_world *w)
{
    if (!zwe_runtime_ok(w))
        return ZWE_INVALID_ARGUMENT;
    zwe_preview preview;
    zwe_status status = build_preview(w, &preview);
    if (status != ZWE_OK)
        return status;
    if (!w->tx_count)
        return ZWE_EMPTY;
    status = zwe_journal_append(w);
    if (status != ZWE_OK)
        return status;
    memcpy(w->entities, w->staging, (size_t)w->entity_cap * sizeof *w->entities);
    memset(w->staged_changes, 0,
           (size_t)w->transaction_cap * sizeof *w->staged_changes);
    w->tx_count = 0;
    w->tx_active = false;
    w->failed_op = ZWE_FAILED_OP_NONE;
    return ZWE_OK;
}

zwe_status zwe_tx_abort(zwe_world *w)
{
    if (!zwe_runtime_ok(w))
        return ZWE_INVALID_ARGUMENT;
    if (!w->tx_active)
        return ZWE_NOT_ACTIVE;
    memcpy(w->staging, w->entities, (size_t)w->entity_cap * sizeof *w->staging);
    memset(w->staged_changes, 0,
           (size_t)w->transaction_cap * sizeof *w->staged_changes);
    w->tx_count = 0;
    w->tx_status = ZWE_OK;
    w->tx_active = false;
    w->failed_op = ZWE_FAILED_OP_NONE;
    return ZWE_OK;
}
