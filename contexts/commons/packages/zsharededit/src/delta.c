/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"
#include <string.h>

static bool transaction_after(const zse_operation *ops, size_t count,
                              uint64_t transaction, zcrdt_hlc since)
{
    for (size_t i = 0; i < count; ++i)
        if (ops[i].transaction == transaction && zcrdt_hlc_cmp(ops[i].stamp, since) > 0)
            return true;
    return false;
}

zse_status zse_export_delta(const zse_replica *r, zcrdt_hlc since,
                            zse_operation *out, size_t capacity, size_t *count)
{
    if (!zse_external_ok(r, count, sizeof *count)) return ZSE_INVALID_ARGUMENT;
    *count = 0;
    if (capacity > SIZE_MAX / sizeof *out) return ZSE_OVERFLOW;
    if (capacity && !zse_external_ok(r, out, capacity * sizeof *out))
        return ZSE_INVALID_ARGUMENT;
    size_t needed = 0;
    for (size_t i = 0; i < r->operation_count; ++i)
        needed += transaction_after(r->storage.operations, r->operation_count,
                                    r->storage.operations[i].transaction, since);
    *count = needed;
    if (needed > capacity) return ZSE_CAPACITY;
    if (!needed) return ZSE_OK;
    size_t written = 0;
    for (size_t i = 0; i < r->operation_count; ++i) {
        const zse_operation *op = &r->storage.operations[i];
        if (transaction_after(r->storage.operations, r->operation_count,
                              op->transaction, since)) out[written++] = *op;
    }
    return ZSE_OK;
}

zse_status zse_clock_join(zcrdt_state *clock, const zse_operation *operations,
                          size_t count, uint64_t now_ms)
{
    for (size_t i = 0; i < count; ++i) {
        zcrdt_delta marker = {.key = UINT64_MAX, .reset = operations[i].stamp,
                              .latest = operations[i].stamp};
        zcrdt_status status = zcrdt_merge_delta(clock, &marker, now_ms);
        if (status != ZCRDT_OK) return zse_status_from_zcrdt(status);
    }
    return ZSE_OK;
}

static void restore_actor_counters(zse_replica *r)
{
    uint64_t actor = zse_session_actor(r).replica_id;
    uint64_t sequence = r->seen[actor - 1];
    if (sequence >= r->next_transaction)
        r->next_transaction = sequence == UINT32_MAX ? 0 : (uint32_t)sequence + 1;
    for (size_t i = 0; i < r->operation_count; ++i) {
        const zse_operation *op = &r->storage.operations[i];
        if (op->actor.replica_id != actor || op->edit.type != ZSE_OP_SPAWN ||
            (op->edit.entity >> 56) != actor) continue;
        uint64_t spawn = op->edit.entity & ((UINT64_C(1) << 56) - 1);
        if (spawn >= r->next_spawn) r->next_spawn = spawn + 1;
    }
}

zse_status zse_apply_delta(zse_replica *r, const zse_operation *operations,
                           size_t count, uint64_t now_ms)
{
    if (!zse_runtime_ok(r) || !operations) return ZSE_INVALID_ARGUMENT;
    if (!count) return ZSE_EMPTY;
    if (r->active) return ZSE_ACTIVE;
    if (count > SIZE_MAX / sizeof *operations) return ZSE_OVERFLOW;
    if (!zse_external_ok(r, operations, count * sizeof *operations))
        return ZSE_INVALID_ARGUMENT;
    size_t total = 0;
    zse_status status = zse_candidate_operations(r, operations, count, &total);
    if (status != ZSE_OK) return status;
    zcrdt_state clock = r->clock;
    status = zse_clock_join(&clock, operations, count, now_ms);
    if (status != ZSE_OK) return status;
    size_t entities = 0, conflicts = 0;
    status = zse_reduce(r, total, &entities, &conflicts);
    if (status == ZSE_OK) {
        zse_publish(r, total, entities, conflicts, &clock);
        restore_actor_counters(r);
    }
    return status;
}
