/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"
#include <string.h>

enum { ZSE_STORAGE_RANGES = 13 };

static size_t collect_ranges(const zse_storage *s, zse_range *ranges)
{
    size_t n = 0;
    bool ok = true;
    ok &= zse_range_make(s->entities, s->entity_capacity, sizeof *s->entities, &ranges[n++]);
    ok &= zse_range_make(s->next_entities, s->entity_capacity, sizeof *s->next_entities, &ranges[n++]);
    ok &= zse_range_make(s->operations, s->operation_capacity, sizeof *s->operations, &ranges[n++]);
    ok &= zse_range_make(s->next_operations, s->operation_capacity, sizeof *s->next_operations, &ranges[n++]);
    ok &= zse_range_make(s->staged_operations, s->transaction_capacity, sizeof *s->staged_operations, &ranges[n++]);
    ok &= zse_range_make(s->conflicts, s->conflict_capacity, sizeof *s->conflicts, &ranges[n++]);
    ok &= zse_range_make(s->next_conflicts, s->conflict_capacity, sizeof *s->next_conflicts, &ranges[n++]);
    ok &= zse_range_make(s->disabled, s->operation_capacity, sizeof *s->disabled, &ranges[n++]);
    ok &= zse_range_make(s->edit_entities, s->entity_capacity, sizeof *s->edit_entities, &ranges[n++]);
    ok &= zse_range_make(s->edit_staging, s->entity_capacity, sizeof *s->edit_staging, &ranges[n++]);
    ok &= zse_range_make(s->edit_staged_change, 1, sizeof *s->edit_staged_change, &ranges[n++]);
    ok &= zse_range_make(s->edit_journal_change, 1, sizeof *s->edit_journal_change, &ranges[n++]);
    ok &= zse_range_make(s->edit_journal, 1, sizeof *s->edit_journal, &ranges[n++]);
    return ok ? n : 0;
}

static bool actor_ok(const zse_actor *actor)
{
    return actor && actor->replica_id && actor->replica_id <= ZSE_MAX_ACTORS &&
        (actor->kind == ZSE_HUMAN || actor->kind == ZSE_AI_AGENT) &&
        !(actor->permissions & ~ZSE_PERMISSION_MASK) &&
        actor->scope.first <= actor->scope.last;
}

static bool capacities_ok(const zse_storage *s)
{
    return s && s->entity_capacity && s->entity_capacity <= UINT32_MAX &&
        s->operation_capacity && s->transaction_capacity &&
        s->transaction_capacity <= s->operation_capacity && s->conflict_capacity;
}

static bool ranges_disjoint(const zse_range *ranges, size_t count)
{
    for (size_t i = 0; i < count; ++i)
        for (size_t j = i + 1; j < count; ++j)
            if (zse_ranges_overlap(ranges[i], ranges[j])) return false;
    return true;
}

static bool storage_ranges_ok(const zse_storage *s)
{
    zse_range ranges[ZSE_STORAGE_RANGES];
    return collect_ranges(s, ranges) == ZSE_STORAGE_RANGES &&
        ranges_disjoint(ranges, ZSE_STORAGE_RANGES);
}

bool zse_range_make(const void *pointer, size_t count, size_t width,
                    zse_range *range)
{
    if (!pointer || !range || !count || !width || count > SIZE_MAX / width)
        return false;
    size_t bytes = count * width;
    uintptr_t first = (uintptr_t)pointer;
    if (first > UINTPTR_MAX - bytes) return false;
    *range = (zse_range){first, first + bytes};
    return true;
}

bool zse_ranges_overlap(zse_range a, zse_range b)
{
    return a.first < b.last && b.first < a.last;
}

zse_status zse_replica_init(zse_replica *replica, const zse_actor *actor,
                            uint64_t max_drift_ms, const zse_storage *storage)
{
    if (!replica || !actor || !storage) return ZSE_INVALID_ARGUMENT;
    zse_actor actor_copy = *actor;
    zse_storage copy = *storage;
    if (!actor_ok(&actor_copy) || !capacities_ok(&copy) || !storage_ranges_ok(&copy))
        return ZSE_INVALID_ARGUMENT;
    zse_range self, ranges[ZSE_STORAGE_RANGES];
    if (!zse_range_make(replica, 1, sizeof *replica, &self)) return ZSE_OVERFLOW;
    collect_ranges(&copy, ranges);
    for (size_t i = 0; i < ZSE_STORAGE_RANGES; ++i)
        if (zse_ranges_overlap(self, ranges[i])) return ZSE_INVALID_ARGUMENT;
    memset(replica, 0, sizeof *replica);
    replica->storage = copy;
    replica->next_transaction = 1;
    replica->next_spawn = 1;
    replica->transaction.handle = zcontract_handle_pack(0, 1, ZSE_TX_TYPE_TAG);
    replica->transaction.failed_op = ZWE_FAILED_OP_NONE;
    if (zcrdt_init(&replica->clock, actor_copy.replica_id, max_drift_ms) != ZCRDT_OK)
        return ZSE_INVALID_ARGUMENT;
    zwe_status status = zwe_world_init(&replica->editor, copy.edit_entities,
        (uint32_t)copy.entity_capacity, copy.edit_staging, copy.edit_staged_change,
        1, copy.edit_journal_change, 1, copy.edit_journal, 1);
    if (status != ZWE_OK) return zse_status_from_zwe(status);
    replica->magic = ZSE_MAGIC_VALUE;
    return zse_session_init(replica, &actor_copy);
}

bool zse_runtime_ok(const zse_replica *r)
{
    return r && r->magic == ZSE_MAGIC_VALUE && capacities_ok(&r->storage) &&
        r->operation_count <= r->storage.operation_capacity &&
        r->entity_slots <= r->storage.entity_capacity &&
        r->conflict_count <= r->storage.conflict_capacity &&
        r->transaction.count <= r->storage.transaction_capacity &&
        r->preview_count <= ZSE_PREVIEW_CONFLICTS;
}

bool zse_external_ok(const zse_replica *r, const void *pointer, size_t bytes)
{
    zse_range output, self, ranges[ZSE_STORAGE_RANGES];
    if (!zse_runtime_ok(r) || !zse_range_make(pointer, 1, bytes, &output) ||
        !zse_range_make(r, 1, sizeof *r, &self)) return false;
    if (zse_ranges_overlap(output, self) ||
        collect_ranges(&r->storage, ranges) != ZSE_STORAGE_RANGES) return false;
    for (size_t i = 0; i < ZSE_STORAGE_RANGES; ++i)
        if (zse_ranges_overlap(output, ranges[i])) return false;
    return true;
}

size_t zse_world_entity_count(const zse_replica *r)
{
    if (!zse_runtime_ok(r)) return 0;
    size_t count = 0;
    for (size_t i = 0; i < r->entity_slots; ++i) count += r->storage.entities[i].live;
    return count;
}

const zse_entity *zse_world_get(const zse_replica *r, zse_entity_id id)
{
    if (!zse_runtime_ok(r) || !id) return NULL;
    size_t i = zse_find_entity(r->storage.entities, r->entity_slots, id, true);
    return i < r->entity_slots ? &r->storage.entities[i] : NULL;
}

size_t zse_conflict_count(const zse_replica *r)
{
    return zse_runtime_ok(r) ? r->conflict_count : 0;
}

const zse_conflict *zse_conflict_at(const zse_replica *r, size_t index)
{
    if (!zse_runtime_ok(r) || index >= r->conflict_count) return NULL;
    return &r->storage.conflicts[index];
}
