/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

static zse_status target_policy(const zse_replica *r, uint64_t transaction)
{
    zse_actor actor = zse_session_actor(r);
    if (!(actor.permissions & ZSE_PERM_UNDO)) return ZSE_POLICY_REJECTED;
    if (zse_transaction_actor(transaction) != actor.replica_id &&
        !(actor.permissions & ZSE_PERM_LOCK_OVERRIDE)) return ZSE_POLICY_REJECTED;
    return ZSE_OK;
}

static zse_status inspect_target(zse_replica *r, uint64_t transaction,
                                 bool compensation, size_t *targets)
{
    size_t count = 0;
    bool active = false;
    zse_actor actor = zse_session_actor(r);
    for (size_t i = 0; i < r->operation_count; ++i) {
        const zse_operation *op = &r->storage.operations[i];
        if (op->transaction != transaction) continue;
        if ((op->edit.type == ZSE_OP_COMPENSATE) != compensation)
            return ZSE_INVALID_ARGUMENT;
        zse_status status = zse_revert_target_policy(&actor, r->storage.operations,
                                                     r->operation_count, i);
        if (status != ZSE_OK) return status;
        ++count;
        active |= !r->storage.disabled[i];
    }
    if (!count) return ZSE_NOT_FOUND;
    if (!active) return compensation ? ZSE_NO_REDO : ZSE_NO_UNDO;
    *targets = count;
    return ZSE_OK;
}

static zse_status prepare_revert(zse_replica *r, uint64_t transaction,
                                 bool compensation, size_t *targets)
{
    size_t operations = 0, entities = 0, conflicts = 0;
    zse_status status = zse_candidate_operations(r, NULL, 0, &operations);
    if (status == ZSE_OK) status = zse_reduce(r, operations, &entities, &conflicts);
    if (status != ZSE_OK) return status;
    return inspect_target(r, transaction, compensation, targets);
}

static zse_status append_targets(zse_replica *r, uint64_t transaction)
{
    for (size_t i = 0; i < r->operation_count; ++i) {
        const zse_operation *target = &r->storage.operations[i];
        if (target->transaction != transaction) continue;
        zse_edit edit = {.type = ZSE_OP_COMPENSATE};
        zse_operation_id id = {target->transaction, target->index};
        zse_status status = zse_append_staged(r, &edit, id, NULL);
        if (status != ZSE_OK) return status;
    }
    return ZSE_OK;
}

static zse_status revert(zse_replica *r, uint64_t now_ms, uint64_t transaction,
                         uint64_t *compensation_id, bool compensation)
{
    if (!zse_runtime_ok(r) || !transaction) return ZSE_INVALID_ARGUMENT;
    if (compensation_id &&
        !zse_external_ok(r, compensation_id, sizeof *compensation_id))
        return ZSE_INVALID_ARGUMENT;
    if (compensation_id) *compensation_id = 0;
    if (r->active) return ZSE_ACTIVE;
    zse_status status = target_policy(r, transaction);
    if (status != ZSE_OK) return status;
    size_t targets = 0;
    status = prepare_revert(r, transaction, compensation, &targets);
    if (status != ZSE_OK) return status;
    if (targets > r->storage.transaction_capacity) return ZSE_CAPACITY;
    zse_tx tx;
    status = zse_tx_begin(r, now_ms, &tx);
    if (status == ZSE_OK) status = append_targets(r, transaction);
    if (status == ZSE_OK) status = zse_finish_transaction(r, compensation_id);
    if (status != ZSE_OK && r->active) (void)zse_tx_abort(r, tx);
    return status;
}

zse_status zse_undo(zse_replica *r, uint64_t now_ms, uint64_t transaction,
                    uint64_t *compensation_id)
{
    return revert(r, now_ms, transaction, compensation_id, false);
}

zse_status zse_redo(zse_replica *r, uint64_t now_ms, uint64_t transaction,
                    uint64_t *compensation_id)
{
    return revert(r, now_ms, transaction, compensation_id, true);
}
