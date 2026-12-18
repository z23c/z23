/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"
#include <string.h>

uint64_t zse_transaction_id(uint64_t actor, uint32_t sequence)
{
    return actor << 32 | sequence;
}

uint64_t zse_transaction_actor(uint64_t transaction)
{
    return transaction >> 32;
}

uint32_t zse_transaction_sequence(uint64_t transaction)
{
    return (uint32_t)transaction;
}

zse_entity_id zse_automatic_entity(uint64_t actor, uint64_t sequence)
{
    return actor << 56 | sequence;
}

int zse_operation_compare(const zse_operation *a, const zse_operation *b)
{
    int stamp = zcrdt_hlc_cmp(a->stamp, b->stamp);
    if (stamp) return stamp;
    if (a->transaction != b->transaction)
        return a->transaction > b->transaction ? 1 : -1;
    return (a->index > b->index) - (a->index < b->index);
}

static bool edit_equal(const zse_edit *a, const zse_edit *b)
{
    return a->type == b->type && a->entity == b->entity && a->cell == b->cell &&
        a->property == b->property && a->lock_owner == b->lock_owner &&
        a->locked == b->locked && !memcmp(&a->transform, &b->transform, sizeof a->transform);
}

static bool actor_equal(const zse_actor *a, const zse_actor *b)
{
    return a->replica_id == b->replica_id && a->kind == b->kind &&
        a->permissions == b->permissions && a->scope.first == b->scope.first &&
        a->scope.last == b->scope.last;
}

bool zse_operation_equal(const zse_operation *a, const zse_operation *b)
{
    return a && b && zse_transaction_meta_equal(a, b) && edit_equal(&a->edit, &b->edit) &&
        !zcrdt_hlc_cmp(a->stamp, b->stamp) && a->index == b->index &&
        a->target.transaction == b->target.transaction && a->target.index == b->target.index;
}

bool zse_transaction_meta_equal(const zse_operation *a, const zse_operation *b)
{
    return a->transaction == b->transaction && a->transaction_ops == b->transaction_ops &&
        actor_equal(&a->actor, &b->actor) &&
        !memcmp(a->base_seen, b->base_seen, sizeof a->base_seen);
}

static bool transform_zero(const zwe_transform *transform)
{
    for (unsigned i = 0; i < 3; ++i)
        if (transform->position[i] != 0.0 || transform->scale[i] != 0.0) return false;
    for (unsigned i = 0; i < 4; ++i)
        if (transform->quaternion[i] != 0.0) return false;
    return true;
}

static bool unused_edit_ok(const zse_edit *edit)
{
    return !edit->cell && !edit->lock_owner && !edit->locked;
}

static zse_status validate_spawn(const zse_edit *edit, uint64_t actor)
{
    if ((edit->entity >> 56) != actor) return ZSE_POLICY_REJECTED;
    if (!zwe_transform_valid(&edit->transform)) return ZSE_INVALID_TRANSFORM;
    if (!edit->locked && edit->lock_owner) return ZSE_INVALID_ARGUMENT;
    if (edit->locked && (!edit->lock_owner || edit->lock_owner > ZSE_MAX_ACTORS))
        return ZSE_INVALID_ARGUMENT;
    return ZSE_OK;
}

static zse_status validate_compensation(const zse_edit *edit,
                                        zse_operation_id target)
{
    bool ok = !edit->entity && unused_edit_ok(edit) && !edit->property &&
        transform_zero(&edit->transform) && target.transaction;
    return ok ? ZSE_OK : ZSE_INVALID_ARGUMENT;
}

static zse_status validate_simple_edit(const zse_edit *edit)
{
    if (!unused_edit_ok(edit)) return ZSE_INVALID_ARGUMENT;
    if (edit->type == ZSE_OP_SET_TRANSFORM) {
        if (edit->property) return ZSE_INVALID_ARGUMENT;
        return zwe_transform_valid(&edit->transform) ? ZSE_OK : ZSE_INVALID_TRANSFORM;
    }
    if (edit->type == ZSE_OP_SET_PROPERTY)
        return transform_zero(&edit->transform) ? ZSE_OK : ZSE_INVALID_ARGUMENT;
    if (edit->type == ZSE_OP_DELETE) {
        bool ok = !edit->property && transform_zero(&edit->transform);
        return ok ? ZSE_OK : ZSE_INVALID_ARGUMENT;
    }
    return ZSE_INVALID_ARGUMENT;
}

static zse_status validate_edit(const zse_edit *edit, zse_operation_id target,
                                 uint64_t actor)
{
    if (edit->type == ZSE_OP_COMPENSATE) return validate_compensation(edit, target);
    if (target.transaction || !edit->entity) return ZSE_INVALID_ARGUMENT;
    if (edit->type == ZSE_OP_SPAWN) return validate_spawn(edit, actor);
    return validate_simple_edit(edit);
}

zse_status zse_operation_validate(const zse_operation *op)
{
    if (!op || !op->actor.replica_id || op->actor.replica_id > ZSE_MAX_ACTORS ||
        (op->actor.kind != ZSE_HUMAN && op->actor.kind != ZSE_AI_AGENT) ||
        (op->actor.permissions & ~ZSE_PERMISSION_MASK) ||
        op->actor.scope.first > op->actor.scope.last)
        return ZSE_INVALID_ARGUMENT;
    if (op->transaction != zse_transaction_id(op->actor.replica_id,
            zse_transaction_sequence(op->transaction)) ||
        !zse_transaction_sequence(op->transaction) || !op->transaction_ops ||
        op->index >= op->transaction_ops || op->stamp.peer_id != op->actor.replica_id)
        return ZSE_INVALID_ARGUMENT;
    for (size_t i = 0; i < ZSE_MAX_ACTORS; ++i)
        if (op->base_seen[i] > UINT32_MAX) return ZSE_INVALID_ARGUMENT;
    return validate_edit(&op->edit, op->target, op->actor.replica_id);
}

size_t zse_find_operation(const zse_operation *operations, size_t count,
                          zse_operation_id id)
{
    for (size_t i = 0; i < count; ++i)
        if (operations[i].transaction == id.transaction && operations[i].index == id.index)
            return i;
    return count;
}

size_t zse_find_entity(const zse_entity *entities, size_t count, zse_entity_id id,
                       bool live_only)
{
    for (size_t i = 0; i < count; ++i)
        if (entities[i].id == id && (!live_only || entities[i].live)) return i;
    return count;
}

void zse_sort_records(void *base, size_t count, size_t size,
                      int (*cmp)(const void *, const void *))
{
    uint8_t *bytes = base;
    for (size_t i = 1; i < count; ++i) {
        for (size_t j = i;
             j > 0 && cmp(bytes + j * size, bytes + (j - 1) * size) < 0; --j) {
            uint8_t *a = bytes + j * size;
            uint8_t *b = bytes + (j - 1) * size;
            for (size_t k = 0; k < size; ++k) {
                uint8_t tmp = a[k];
                a[k] = b[k];
                b[k] = tmp;
            }
        }
    }
}

static int operation_cmp_void(const void *a, const void *b)
{
    return zse_operation_compare(a, b);
}

static bool transaction_complete(const zse_operation *ops, size_t count, size_t first)
{
    size_t found = 0;
    for (size_t i = 0; i < count; ++i) {
        if (ops[i].transaction != ops[first].transaction) continue;
        if (!zse_transaction_meta_equal(&ops[i], &ops[first])) return false;
        ++found;
    }
    if (found != ops[first].transaction_ops) return false;
    for (uint32_t index = 0; index < ops[first].transaction_ops; ++index)
        if (zse_find_operation(ops, count,
                (zse_operation_id){ops[first].transaction, index}) == count) return false;
    return true;
}

static zse_status validate_transactions(const zse_operation *ops, size_t count)
{
    for (size_t i = 0; i < count; ++i) {
        if (i && ops[i - 1].transaction == ops[i].transaction) continue;
        if (!transaction_complete(ops, count, i)) return ZSE_INVALID_ARGUMENT;
    }
    return ZSE_OK;
}

zse_status zse_candidate_operations(zse_replica *r, const zse_operation *extra,
                                    size_t count, size_t *result_count)
{
    zse_operation *next = r->storage.next_operations;
    memcpy(next, r->storage.operations, r->operation_count * sizeof *next);
    size_t total = r->operation_count;
    for (size_t i = 0; i < count; ++i) {
        zse_status status = zse_operation_validate(&extra[i]);
        if (status != ZSE_OK) return status;
        zse_operation_id id = {extra[i].transaction, extra[i].index};
        size_t at = zse_find_operation(next, total, id);
        if (at < total) {
            if (!zse_operation_equal(&next[at], &extra[i])) return ZSE_INVALID_ARGUMENT;
            continue;
        }
        if (total == r->storage.operation_capacity) return ZSE_CAPACITY;
        next[total++] = extra[i];
    }
    zse_sort_records(next, total, sizeof *next, operation_cmp_void);
    zse_status status = validate_transactions(next, total);
    if (status == ZSE_OK) *result_count = total;
    return status;
}
