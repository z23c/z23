/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"
#include <string.h>

static zse_field operation_field(const zse_operation *op)
{
    if (op->edit.type == ZSE_OP_SET_TRANSFORM) return ZSE_FIELD_TRANSFORM;
    if (op->edit.type == ZSE_OP_SET_PROPERTY) return ZSE_FIELD_PROPERTY;
    return ZSE_FIELD_ENTITY;
}

static bool concurrent(const zse_operation *a, const zse_operation *b)
{
    if (a->transaction == b->transaction) return false;
    uint64_t aa = a->actor.replica_id, ba = b->actor.replica_id;
    bool a_saw_b = a->base_seen[ba - 1] >= zse_transaction_sequence(b->transaction);
    bool b_saw_a = b->base_seen[aa - 1] >= zse_transaction_sequence(a->transaction);
    return !a_saw_b && !b_saw_a;
}

static bool same_domain(const zse_operation *a, const zse_operation *b)
{
    if (a->edit.entity != b->edit.entity) return false;
    if (a->edit.type == ZSE_OP_DELETE || b->edit.type == ZSE_OP_DELETE) return true;
    return operation_field(a) == operation_field(b);
}

static zse_conflict make_conflict(const zse_operation *a, const zse_operation *b)
{
    zse_conflict row = {.entity = a->edit.entity, .field = operation_field(a)};
    row.kind = a->edit.type == ZSE_OP_DELETE || b->edit.type == ZSE_OP_DELETE ?
        ZSE_DELETE_VS_UPDATE : ZSE_LWW_RESOLVED;
    row.first = (zse_operation_id){a->transaction, a->index};
    row.second = (zse_operation_id){b->transaction, b->index};
    row.winner = zse_operation_compare(a, b) > 0 ? row.first : row.second;
    return row;
}

static zse_status record_conflict(zse_replica *r, zse_conflict row, size_t *count)
{
    if (*count == r->storage.conflict_capacity) return ZSE_CAPACITY;
    r->storage.next_conflicts[(*count)++] = row;
    return ZSE_OK;
}

static zse_status pair_conflicts(zse_replica *r, size_t count, size_t *conflicts)
{
    const zse_operation *ops = r->storage.next_operations;
    for (size_t i = 0; i < count; ++i) {
        if (ops[i].edit.type == ZSE_OP_COMPENSATE) continue;
        for (size_t j = i + 1; j < count; ++j) {
            if (ops[j].edit.type == ZSE_OP_COMPENSATE ||
                !concurrent(&ops[i], &ops[j]) || !same_domain(&ops[i], &ops[j]))
                continue;
            zse_status status = record_conflict(r, make_conflict(&ops[i], &ops[j]), conflicts);
            if (status != ZSE_OK) return status;
        }
    }
    return ZSE_OK;
}

static bool scope_ok(const zse_actor *actor, uint64_t cell)
{
    return actor->scope.first <= cell && cell <= actor->scope.last;
}

static zse_status target_cell_policy(const zse_actor *actor, const zse_operation *ops,
                                     size_t count, const zse_edit *edit)
{
    if ((edit->type == ZSE_OP_SPAWN || edit->type == ZSE_OP_DELETE) &&
        !(actor->permissions & ZSE_PERM_DELETE)) return ZSE_POLICY_REJECTED;
    if (edit->type == ZSE_OP_SPAWN)
        return scope_ok(actor, edit->cell) ? ZSE_OK : ZSE_POLICY_REJECTED;
    /* The spawn records the cell even when the entity is absent. */
    for (size_t i = 0; i < count; ++i)
        if (ops[i].edit.type == ZSE_OP_SPAWN && ops[i].edit.entity == edit->entity)
            return scope_ok(actor, ops[i].edit.cell) ? ZSE_OK : ZSE_POLICY_REJECTED;
    return ZSE_NOT_FOUND;
}

zse_status zse_revert_target_policy(const zse_actor *actor, const zse_operation *ops,
                                    size_t count, size_t target)
{
    /* Redo inherits the original edit's cell and lifetime permission. */
    while (ops[target].edit.type == ZSE_OP_COMPENSATE) {
        size_t next = zse_find_operation(ops, count, ops[target].target);
        if (next == count) return ZSE_NOT_FOUND;
        if (zcrdt_hlc_cmp(ops[next].stamp, ops[target].stamp) >= 0)
            return ZSE_POLICY_REJECTED;
        target = next;
    }
    return target_cell_policy(actor, ops, count, &ops[target].edit);
}

static zse_status compensation_policy(const zse_operation *ops, size_t count,
                                       size_t marker, size_t target)
{
    const zse_operation *op = &ops[marker];
    uint64_t target_actor = zse_transaction_actor(op->target.transaction);
    if (!(op->actor.permissions & ZSE_PERM_UNDO) ||
        (target_actor != op->actor.replica_id &&
         !(op->actor.permissions & ZSE_PERM_LOCK_OVERRIDE))) return ZSE_POLICY_REJECTED;
    if (target == count) return ZSE_NOT_FOUND;
    if (zcrdt_hlc_cmp(ops[target].stamp, op->stamp) >= 0) return ZSE_POLICY_REJECTED;
    return zse_revert_target_policy(&op->actor, ops, count, target);
}

static void compute_disabled(zse_replica *r, size_t count)
{
    const zse_operation *ops = r->storage.next_operations;
    memset(r->storage.disabled, 0, count);
    for (size_t i = count; i > 0; --i) {
        size_t target = i - 1;
        for (size_t j = i; j < count; ++j) {
            if (ops[j].edit.type != ZSE_OP_COMPENSATE || r->storage.disabled[j] ||
                ops[j].target.transaction != ops[target].transaction ||
                ops[j].target.index != ops[target].index ||
                compensation_policy(ops, count, j, target) != ZSE_OK) continue;
            r->storage.disabled[target] = 1;
        }
    }
}

static uint32_t needed_permission(zse_op_type type)
{
    switch (type) {
    case ZSE_OP_SPAWN: return ZSE_PERM_SPAWN;
    case ZSE_OP_SET_TRANSFORM: return ZSE_PERM_TRANSFORM;
    case ZSE_OP_SET_PROPERTY: return ZSE_PERM_PROPERTY;
    case ZSE_OP_DELETE: return ZSE_PERM_DELETE;
    default: return 0;
    }
}

static zse_status normal_policy(const zse_replica *r, const zse_operation *op,
                                size_t *entity_index)
{
    uint32_t permission = needed_permission(op->edit.type);
    if (!(op->actor.permissions & permission)) return ZSE_POLICY_REJECTED;
    if (op->edit.type == ZSE_OP_SPAWN)
        return scope_ok(&op->actor, op->edit.cell) ? ZSE_OK : ZSE_POLICY_REJECTED;
    size_t i = zse_find_entity(r->storage.next_entities, *entity_index,
                               op->edit.entity, false);
    if (i == *entity_index || !r->storage.next_entities[i].live) return ZSE_STALE_HANDLE;
    *entity_index = i;
    const zse_entity *entity = &r->storage.next_entities[i];
    if (!scope_ok(&op->actor, entity->cell)) return ZSE_POLICY_REJECTED;
    if (entity->locked && entity->lock_owner != op->actor.replica_id &&
        !(op->actor.permissions & ZSE_PERM_LOCK_OVERRIDE)) return ZSE_POLICY_REJECTED;
    return ZSE_OK;
}

static bool duplicate_spawn(const zse_operation *ops, size_t index)
{
    for (size_t i = 0; i < index; ++i)
        if (ops[i].edit.type == ZSE_OP_SPAWN &&
            ops[i].edit.entity == ops[index].edit.entity) return true;
    return false;
}

static zwe_handle entity_handle(const zse_replica *r, size_t slot)
{
    return (zwe_handle)r->editor.entities[slot].generation << 32 | (uint32_t)slot;
}

static zwe_op native_edit(const zse_replica *r, const zse_operation *op,
                          size_t entity_index)
{
    zwe_op edit = {.type = ZWE_SET_TAGS, .transform = op->edit.transform,
                   .tags = op->edit.property};
    if (op->edit.type == ZSE_OP_SPAWN) edit.type = ZWE_CREATE;
    if (op->edit.type == ZSE_OP_SET_TRANSFORM) edit.type = ZWE_SET_TRANSFORM;
    if (op->edit.type == ZSE_OP_DELETE) edit.type = ZWE_DELETE;
    if (op->edit.type != ZSE_OP_SPAWN) edit.entity = entity_handle(r, entity_index);
    return edit;
}

static void update_entity(zse_replica *r, const zse_operation *op,
                          size_t index, zwe_handle created, size_t *slots)
{
    if (op->edit.type == ZSE_OP_SPAWN) index = (uint32_t)created;
    zse_entity *entity = &r->storage.next_entities[index];
    if (op->edit.type == ZSE_OP_SPAWN) {
        *entity = (zse_entity){.id = op->edit.entity, .cell = op->edit.cell,
            .property = op->edit.property, .lock_owner = op->edit.lock_owner,
            .transform = op->edit.transform, .live = true, .locked = op->edit.locked};
        if (*slots <= index) *slots = index + 1;
    } else if (op->edit.type == ZSE_OP_DELETE) {
        entity->live = false;
    } else if (op->edit.type == ZSE_OP_SET_TRANSFORM) {
        entity->transform = op->edit.transform;
    } else {
        entity->property = op->edit.property;
    }
}

static zse_status apply_edit(zse_replica *r, const zse_operation *op,
                             size_t *slots, bool *skipped)
{
    size_t entity_index = *slots;
    zse_status status = normal_policy(r, op, &entity_index);
    if (status == ZSE_STALE_HANDLE) {
        *skipped = true;
        return ZSE_OK;
    }
    if (status != ZSE_OK) return status;
    if (op->edit.type == ZSE_OP_SPAWN && duplicate_spawn(r->storage.next_operations,
            (size_t)(op - r->storage.next_operations))) return ZSE_POLICY_REJECTED;
    zwe_op edit = native_edit(r, op, entity_index);
    zwe_handle created = ZWE_ROOT;
    if (zwe_tx_begin(&r->editor) != ZWE_OK) return ZSE_INVALID_STATE;
    zwe_status result = zwe_tx_add(&r->editor, &edit, &created);
    if (result == ZWE_OK) result = zwe_tx_commit(&r->editor);
    if (result != ZWE_OK) {
        (void)zwe_tx_abort(&r->editor);
        return zse_status_from_zwe(result);
    }
    update_entity(r, op, entity_index, created, slots);
    return ZSE_OK;
}

static int conflict_compare(const zse_conflict *a, const zse_conflict *b)
{
    if (a->kind != b->kind) return a->kind > b->kind ? 1 : -1;
    if (a->entity != b->entity) return a->entity > b->entity ? 1 : -1;
    if (a->field != b->field) return a->field > b->field ? 1 : -1;
    if (a->first.transaction != b->first.transaction)
        return a->first.transaction > b->first.transaction ? 1 : -1;
    if (a->first.index != b->first.index) return a->first.index > b->first.index ? 1 : -1;
    if (a->second.transaction != b->second.transaction)
        return a->second.transaction > b->second.transaction ? 1 : -1;
    return (a->second.index > b->second.index) - (a->second.index < b->second.index);
}

static int conflict_cmp_void(const void *a, const void *b)
{
    return conflict_compare(a, b);
}

static zse_status compensation_conflict(zse_replica *r, size_t index, size_t count,
                                        size_t *conflicts)
{
    const zse_operation *ops = r->storage.next_operations;
    size_t target = zse_find_operation(ops, count, ops[index].target);
    if (compensation_policy(ops, count, index, target) != ZSE_POLICY_REJECTED)
        return ZSE_OK;
    zse_conflict row = {.kind = ZSE_CONFLICT_POLICY_REJECTED, .field = ZSE_FIELD_ENTITY,
        .first = {ops[index].transaction, ops[index].index}};
    return record_conflict(r, row, conflicts);
}

static uint64_t seen_prefix(const zse_operation *ops, size_t count, uint64_t actor)
{
    uint32_t sequence = 0;
    while (sequence < UINT32_MAX) {
        uint64_t transaction = zse_transaction_id(actor, sequence + 1);
        size_t i = 0;
        while (i < count && ops[i].transaction != transaction) ++i;
        if (i == count) break;
        ++sequence;
    }
    return sequence;
}

void zse_publish(zse_replica *r, size_t operations, size_t entities,
                 size_t conflicts, const zcrdt_state *clock)
{
    memcpy(r->storage.operations, r->storage.next_operations,
           operations * sizeof *r->storage.operations);
    memcpy(r->storage.entities, r->storage.next_entities,
           entities * sizeof *r->storage.entities);
    memcpy(r->storage.conflicts, r->storage.next_conflicts,
           conflicts * sizeof *r->storage.conflicts);
    r->operation_count = operations;
    r->entity_slots = entities;
    r->conflict_count = conflicts;
    r->clock = *clock;
    for (size_t i = 0; i < ZSE_MAX_ACTORS; ++i)
        r->seen[i] = seen_prefix(r->storage.operations, operations, i + 1);
}

zse_status zse_reduce(zse_replica *r, size_t count, size_t *entities,
                      size_t *conflicts)
{
    size_t conflict_count = 0;
    zse_status status = pair_conflicts(r, count, &conflict_count);
    if (status != ZSE_OK) return status;
    compute_disabled(r, count);
    memset(r->storage.next_entities, 0,
           r->storage.entity_capacity * sizeof *r->storage.next_entities);
    zwe_status init = zwe_world_init(&r->editor, r->storage.edit_entities,
        (uint32_t)r->storage.entity_capacity, r->storage.edit_staging,
        r->storage.edit_staged_change, 1, r->storage.edit_journal_change, 1,
        r->storage.edit_journal, 1);
    if (init != ZWE_OK) return zse_status_from_zwe(init);
    size_t slots = 0;
    for (size_t i = 0; i < count; ++i) {
        if (r->storage.disabled[i]) continue;
        const zse_operation *op = &r->storage.next_operations[i];
        if (op->edit.type == ZSE_OP_COMPENSATE) {
            status = compensation_conflict(r, i, count, &conflict_count);
        } else {
            bool skipped = false;
            status = apply_edit(r, op, &slots, &skipped);
            if (status == ZSE_POLICY_REJECTED) {
                zse_conflict row = {.kind = ZSE_CONFLICT_POLICY_REJECTED,
                    .field = operation_field(op), .entity = op->edit.entity,
                    .first = {op->transaction, op->index}};
                status = record_conflict(r, row, &conflict_count);
            }
        }
        if (status != ZSE_OK) return status;
    }
    zse_sort_records(r->storage.next_conflicts, conflict_count,
                     sizeof *r->storage.next_conflicts, conflict_cmp_void);
    *entities = slots;
    *conflicts = conflict_count;
    return ZSE_OK;
}
