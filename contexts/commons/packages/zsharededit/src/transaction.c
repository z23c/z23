/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"
#include <string.h>

bool zse_handle_ok(const zse_replica *r, zse_tx tx)
{
    if (!r->active || tx != r->transaction.handle) return false;
    struct zcontract_parts parts = zcontract_handle_unpack(tx);
    return zcontract_handle_is_valid(tx) && !parts.index &&
        parts.type_tag == ZSE_TX_TYPE_TAG;
}

static zse_status check_tx(const zse_replica *r, zse_tx tx)
{
    if (!zse_runtime_ok(r)) return ZSE_INVALID_ARGUMENT;
    if (r->active) return zse_handle_ok(r, tx) ? ZSE_OK : ZSE_STALE_HANDLE;
    return tx == r->transaction.handle ? ZSE_NOT_ACTIVE : ZSE_STALE_HANDLE;
}

void zse_retire_handle(zse_replica *r)
{
    (void)zcontract_handle_advance(&r->transaction.handle);
    r->active = false;
    r->transaction.count = 0;
    r->transaction.entity_slots = 0;
    r->transaction.status = ZSE_OK;
    r->transaction.failed_op = ZWE_FAILED_OP_NONE;
    memset(r->storage.staged_operations, 0,
           r->storage.transaction_capacity * sizeof *r->storage.staged_operations);
}

zse_status zse_tx_begin(zse_replica *r, uint64_t now_ms, zse_tx *out)
{
    if (!zse_runtime_ok(r) || !zse_external_ok(r, out, sizeof *out))
        return ZSE_INVALID_ARGUMENT;
    *out = 0;
    if (r->active) return ZSE_ACTIVE;
    if (!r->next_transaction || r->next_spawn >= (UINT64_C(1) << 56)) return ZSE_OVERFLOW;
    zse_actor actor = zse_session_actor(r);
    zse_tx handle = r->transaction.handle;
    r->transaction = (zse_transaction){.handle = handle,
        .transaction = zse_transaction_id(actor.replica_id, r->next_transaction),
        .now_ms = now_ms, .next_spawn = r->next_spawn, .clock = r->clock,
        .status = ZSE_OK, .failed_op = ZWE_FAILED_OP_NONE,
        .entity_slots = r->entity_slots};
    memcpy(r->transaction.base_seen, r->seen, sizeof r->seen);
    memcpy(r->storage.next_entities, r->storage.entities,
           r->entity_slots * sizeof *r->storage.next_entities);
    r->active = true;
    *out = handle;
    return ZSE_OK;
}

static zse_field edit_field(zse_op_type type)
{
    if (type == ZSE_OP_SET_TRANSFORM) return ZSE_FIELD_TRANSFORM;
    if (type == ZSE_OP_SET_PROPERTY) return ZSE_FIELD_PROPERTY;
    return ZSE_FIELD_ENTITY;
}

static zse_status fail_stage(zse_replica *r, zse_status status, const zse_edit *edit)
{
    if (r->transaction.status == ZSE_OK) {
        r->transaction.status = status;
        r->transaction.failed_op = (uint32_t)r->transaction.count;
        r->transaction.error = (zse_conflict){.kind = ZSE_CONFLICT_POLICY_REJECTED,
            .field = edit_field(edit->type), .entity = edit->entity,
            .first = {r->transaction.transaction, r->transaction.failed_op}};
    }
    return status;
}

static uint32_t edit_permission(zse_op_type type)
{
    switch (type) {
    case ZSE_OP_SPAWN: return ZSE_PERM_SPAWN;
    case ZSE_OP_SET_TRANSFORM: return ZSE_PERM_TRANSFORM;
    case ZSE_OP_SET_PROPERTY: return ZSE_PERM_PROPERTY;
    case ZSE_OP_DELETE: return ZSE_PERM_DELETE;
    case ZSE_OP_COMPENSATE: return ZSE_PERM_UNDO;
    default: return 0;
    }
}

static bool spawn_known(const zse_replica *r, zse_entity_id id)
{
    for (size_t i = 0; i < r->operation_count; ++i)
        if (r->storage.operations[i].edit.type == ZSE_OP_SPAWN &&
            r->storage.operations[i].edit.entity == id) return true;
    for (size_t i = 0; i < r->transaction.count; ++i)
        if (r->storage.staged_operations[i].edit.type == ZSE_OP_SPAWN &&
            r->storage.staged_operations[i].edit.entity == id) return true;
    return false;
}

static zse_status stage_policy(zse_replica *r, const zse_edit *edit,
                               const zse_actor *actor)
{
    if (!(actor->permissions & edit_permission(edit->type))) return ZSE_POLICY_REJECTED;
    if (edit->type == ZSE_OP_COMPENSATE) return ZSE_OK;
    if (edit->type == ZSE_OP_SPAWN) {
        if ((edit->entity >> 56) != actor->replica_id ||
            actor->scope.first > edit->cell || actor->scope.last < edit->cell ||
            spawn_known(r, edit->entity)) return ZSE_POLICY_REJECTED;
        return ZSE_OK;
    }
    size_t i = zse_find_entity(r->storage.next_entities, r->transaction.entity_slots,
                               edit->entity, true);
    if (i == r->transaction.entity_slots) return ZSE_STALE_HANDLE;
    const zse_entity *entity = &r->storage.next_entities[i];
    if (actor->scope.first > entity->cell || actor->scope.last < entity->cell)
        return ZSE_POLICY_REJECTED;
    if (entity->locked && entity->lock_owner != actor->replica_id &&
        !(actor->permissions & ZSE_PERM_LOCK_OVERRIDE)) return ZSE_POLICY_REJECTED;
    return ZSE_OK;
}

static zse_status prepare_edit(zse_replica *r, const zse_edit *input,
                               zse_edit *edit, zse_entity_id *created)
{
    *edit = *input;
    zse_actor actor = zse_session_actor(r);
    if (edit->type == ZSE_OP_SPAWN && !edit->entity) {
        edit->entity = zse_automatic_entity(actor.replica_id, r->transaction.next_spawn);
        if (!edit->entity || r->transaction.next_spawn >= (UINT64_C(1) << 56))
            return ZSE_OVERFLOW;
    }
    if (created) *created = edit->type == ZSE_OP_SPAWN ? edit->entity : 0;
    return stage_policy(r, edit, &actor);
}

static zse_status validate_candidate(zse_replica *r, size_t *entities,
                                     size_t *conflict_count)
{
    size_t operations = 0;
    zse_status status = zse_candidate_operations(r, r->storage.staged_operations,
                                                 r->transaction.count, &operations);
    if (status == ZSE_OK)
        status = zse_reduce(r, operations, entities, conflict_count);
    return status;
}

zse_status zse_append_staged(zse_replica *r, const zse_edit *input,
                             zse_operation_id target, zse_entity_id *created)
{
    if (r->transaction.count == r->storage.transaction_capacity)
        return fail_stage(r, ZSE_CAPACITY, input);
    zse_edit edit;
    uint64_t old_spawn = r->transaction.next_spawn;
    zse_status status = prepare_edit(r, input, &edit, created);
    if (status != ZSE_OK) return fail_stage(r, status, &edit);
    zcrdt_state old_clock = r->transaction.clock;
    zcrdt_status tick = zcrdt_tick(&r->transaction.clock, r->transaction.now_ms);
    if (tick != ZCRDT_OK) return fail_stage(r, zse_status_from_zcrdt(tick), &edit);
    zcrdt_hlc stamp = r->transaction.clock.clock;
    size_t index = r->transaction.count++;
    zse_operation *op = &r->storage.staged_operations[index];
    *op = (zse_operation){.edit = edit, .actor = zse_session_actor(r), .stamp = stamp,
        .transaction = r->transaction.transaction, .index = (uint32_t)index,
        .transaction_ops = (uint32_t)r->transaction.count, .target = target};
    memcpy(op->base_seen, r->transaction.base_seen, sizeof op->base_seen);
    for (size_t i = 0; i < index; ++i)
        r->storage.staged_operations[i].transaction_ops = (uint32_t)r->transaction.count;
    size_t entities = 0, conflicts = 0;
    status = validate_candidate(r, &entities, &conflicts);
    if (status != ZSE_OK) {
        r->transaction.count = index;
        r->transaction.clock = old_clock;
        r->transaction.next_spawn = old_spawn;
        for (size_t i = 0; i < index; ++i)
            r->storage.staged_operations[i].transaction_ops = (uint32_t)index;
        return fail_stage(r, status, &edit);
    }
    if (input->type == ZSE_OP_SPAWN) ++r->transaction.next_spawn;
    r->transaction.entity_slots = entities;
    return ZSE_OK;
}

zse_status zse_tx_stage(zse_replica *r, zse_tx tx, const zse_edit *edit,
                        zse_entity_id *created)
{
    zse_status status = check_tx(r, tx);
    if (status != ZSE_OK) return status;
    if (!zse_external_ok(r, edit, sizeof *edit) ||
        (created && !zse_external_ok(r, created, sizeof *created)))
        return ZSE_INVALID_ARGUMENT;
    if (created) *created = 0;
    if (r->transaction.status != ZSE_OK) return r->transaction.status;
    if (edit->type == ZSE_OP_COMPENSATE) return fail_stage(r, ZSE_INVALID_ARGUMENT, edit);
    zse_edit copy = *edit;
    zse_entity_id id = 0;
    status = zse_append_staged(r, &copy, (zse_operation_id){0}, &id);
    if (created) *created = status == ZSE_OK ? id : 0;
    return status;
}

static bool preview_conflict(const zse_conflict *row, uint64_t transaction)
{
    return row->first.transaction == transaction || row->second.transaction == transaction;
}

static bool same_entity(const zse_entity *a, const zse_entity *b)
{
    return a->cell == b->cell && a->property == b->property &&
        a->lock_owner == b->lock_owner && a->locked == b->locked &&
        !memcmp(&a->transform, &b->transform, sizeof a->transform);
}

static void preview_diff(const zse_replica *r, zse_preview *out, size_t entities)
{
    const zse_entity *next = r->storage.next_entities;
    for (size_t i = 0; i < entities; ++i) {
        if (!next[i].live) continue;
        size_t old = zse_find_entity(r->storage.entities, r->entity_slots, next[i].id, true);
        if (old == r->entity_slots) ++out->created;
        else if (!same_entity(&next[i], &r->storage.entities[old])) ++out->modified;
    }
    for (size_t i = 0; i < r->entity_slots; ++i) {
        const zse_entity *old = &r->storage.entities[i];
        if (!old->live) continue;
        size_t now = zse_find_entity(next, entities, old->id, true);
        if (now == entities) ++out->deleted;
    }
}

static zse_status fill_preview(zse_replica *r, zse_preview *out, size_t entities,
                               size_t conflicts)
{
    preview_diff(r, out, entities);
    r->preview_count = 0;
    for (size_t i = 0; i < conflicts; ++i) {
        const zse_conflict *row = &r->storage.next_conflicts[i];
        if (!preview_conflict(row, r->transaction.transaction)) continue;
        if (r->preview_count == ZSE_PREVIEW_CONFLICTS) return ZSE_CAPACITY;
        r->preview_items[r->preview_count++] = *row;
    }
    if (r->transaction.status == ZSE_POLICY_REJECTED) {
        if (r->preview_count == ZSE_PREVIEW_CONFLICTS) return ZSE_CAPACITY;
        r->preview_items[r->preview_count++] = r->transaction.error;
    }
    out->conflicts = out->recorded = r->preview_count;
    out->after_digest = zse_entities_digest(r->storage.next_entities, entities);
    return r->transaction.status;
}

zse_status zse_tx_preview(zse_replica *r, zse_tx tx, zse_preview *out)
{
    zse_status status = check_tx(r, tx);
    if (status != ZSE_OK) return status;
    if (!zse_external_ok(r, out, sizeof *out)) return ZSE_INVALID_ARGUMENT;
    *out = (zse_preview){.status = r->transaction.status,
        .pending_ops = r->transaction.count, .failed_op = r->transaction.failed_op,
        .before_digest = zse_world_digest(r), .items = r->preview_items};
    size_t entities = r->transaction.entity_slots, conflicts = 0;
    status = validate_candidate(r, &entities, &conflicts);
    if (status != ZSE_OK) return status;
    return fill_preview(r, out, entities, conflicts);
}

zse_status zse_finish_transaction(zse_replica *r, uint64_t *transaction_id)
{
    if (r->transaction.status != ZSE_OK) return r->transaction.status;
    if (!r->transaction.count) return ZSE_EMPTY;
    size_t entities = 0, conflicts = 0;
    zse_status status = validate_candidate(r, &entities, &conflicts);
    if (status != ZSE_OK) return status;
    if (transaction_id) *transaction_id = r->transaction.transaction;
    size_t operations = r->operation_count + r->transaction.count;
    zse_publish(r, operations, entities, conflicts, &r->transaction.clock);
    r->next_spawn = r->transaction.next_spawn;
    ++r->next_transaction;
    zse_retire_handle(r);
    return ZSE_OK;
}

zse_status zse_tx_commit(zse_replica *r, zse_tx tx, uint64_t *transaction_id)
{
    zse_status status = check_tx(r, tx);
    if (status != ZSE_OK) return status;
    if (transaction_id && !zse_external_ok(r, transaction_id, sizeof *transaction_id))
        return ZSE_INVALID_ARGUMENT;
    if (transaction_id) *transaction_id = 0;
    return zse_finish_transaction(r, transaction_id);
}

zse_status zse_tx_abort(zse_replica *r, zse_tx tx)
{
    zse_status status = check_tx(r, tx);
    if (status == ZSE_OK) zse_retire_handle(r);
    return status;
}
