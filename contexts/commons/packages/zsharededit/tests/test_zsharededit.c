/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#undef NDEBUG
#include <assert.h>
#include "zsharededit/zsharededit.h"
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

enum { EC = 12, OC = 128, TC = 8, CC = 256 };
#define GOLDEN UINT64_C(0x4e21a414a36a27ee)
#define HOUSE UINT64_C(0x0100000000000100)
#define LANDMARK UINT64_C(0x0100000000000101)

typedef struct {
    zse_replica replica;
    zse_entity entities[EC], next_entities[EC];
    zse_operation operations[OC], next_operations[OC], staged[TC];
    zse_conflict conflicts[CC], next_conflicts[CC];
    uint8_t disabled[OC];
    zwe_entity edit_entities[EC], edit_staging[EC];
    zwe_change staged_change, journal_change;
    zwe_journal_entry journal;
} fixture;

static zse_storage store(fixture *f, size_t ec, size_t oc, size_t tc, size_t cc)
{
    return (zse_storage){.entities = f->entities, .next_entities = f->next_entities,
        .operations = f->operations, .next_operations = f->next_operations,
        .staged_operations = f->staged, .conflicts = f->conflicts,
        .next_conflicts = f->next_conflicts, .disabled = f->disabled,
        .edit_entities = f->edit_entities, .edit_staging = f->edit_staging,
        .edit_staged_change = &f->staged_change, .edit_journal_change = &f->journal_change,
        .edit_journal = &f->journal, .entity_capacity = ec, .operation_capacity = oc,
        .transaction_capacity = tc, .conflict_capacity = cc};
}

static void setup(fixture *f, uint64_t id, uint32_t permissions)
{
    zse_actor actor = {.replica_id = id, .kind = id == 3 ? ZSE_AI_AGENT : ZSE_HUMAN,
        .permissions = permissions, .scope = {0, UINT64_MAX}};
    zse_storage storage = store(f, EC, OC, TC, CC);
    assert(zse_replica_init(&f->replica, &actor, 1000, &storage) == ZSE_OK);
}

static zse_edit spawn(zse_entity_id id, uint64_t cell, double x)
{
    zse_edit edit = {.type = ZSE_OP_SPAWN, .entity = id, .cell = cell,
        .transform = zwe_transform_identity(), .property = 7};
    edit.transform.position[0] = x;
    return edit;
}

static zse_edit move(zse_entity_id id, double x)
{
    zse_edit edit = {.type = ZSE_OP_SET_TRANSFORM, .entity = id,
        .transform = zwe_transform_identity()};
    edit.transform.position[0] = x;
    return edit;
}

static uint64_t one(fixture *f, zse_edit edit, uint64_t now)
{
    zse_tx tx;
    uint64_t id;
    assert(zse_tx_begin(&f->replica, now, &tx) == ZSE_OK);
    assert(zse_tx_stage(&f->replica, tx, &edit, NULL) == ZSE_OK);
    assert(zse_tx_commit(&f->replica, tx, &id) == ZSE_OK);
    return id;
}

static void deliver(zse_replica *to, const zse_operation *ops, size_t count)
{
    assert(zse_apply_delta(to, ops, count, 5000) == ZSE_OK);
    assert(zse_apply_delta(to, ops, count, 5000) == ZSE_OK);
}

static size_t snapshot(fixture *f, zse_operation *out)
{
    size_t count;
    assert(zse_export_delta(&f->replica, (zcrdt_hlc){0}, out, OC, &count) == ZSE_OK);
    return count;
}

static void sync(fixture *from, fixture *to)
{
    zse_operation ops[OC];
    size_t count = snapshot(from, ops);
    deliver(&to->replica, ops, count);
}

static void stage_rejected(fixture *f, zse_edit edit)
{
    zse_tx tx;
    zse_entity_id created = 1;
    assert(zse_tx_begin(&f->replica, 100, &tx) == ZSE_OK);
    assert(zse_tx_stage(&f->replica, tx, &edit, &created) == ZSE_POLICY_REJECTED);
    assert(!created);
    assert(zse_tx_commit(&f->replica, tx, NULL) == ZSE_POLICY_REJECTED);
    assert(zse_tx_abort(&f->replica, tx) == ZSE_OK);
}

static void spawn_namespace(fixture *a, fixture *b)
{
    const zse_entity_id first_b = UINT64_C(0x0200000000000001);
    setup(a, 1, ZSE_PERM_ALL);
    setup(b, 2, ZSE_PERM_ALL);
    stage_rejected(a, spawn(first_b, 7, 1));
    assert(!a->replica.operation_count);
    (void)one(a, spawn(HOUSE, 7, 1), 200);
    zse_operation ops[OC];
    assert(snapshot(a, ops) == 1);
    ops[0].edit.entity = first_b;
    assert(zse_apply_delta(&b->replica, ops, 1, 5000) == ZSE_POLICY_REJECTED);
    assert(!b->replica.operation_count);
    (void)one(b, spawn(0, 7, 1), 200);
    assert(zse_world_get(&b->replica, first_b));
}

static void undo_policy(fixture *a, fixture *b)
{
    setup(a, 1, ZSE_PERM_SPAWN | ZSE_PERM_UNDO);
    setup(b, 2, ZSE_PERM_UNDO | ZSE_PERM_LOCK_OVERRIDE);
    uint64_t born = one(a, spawn(HOUSE, 7, 1), 10);
    assert(zse_undo(&a->replica, 20, born, NULL) == ZSE_POLICY_REJECTED);
    assert(a->replica.operation_count == 1 && zse_world_get(&a->replica, HOUSE));
    setup(a, 1, ZSE_PERM_ALL);
    (void)one(a, spawn(HOUSE, 7, 1), 10);
    uint64_t moved = one(a, move(HOUSE, 2), 20);
    sync(a, b);
    assert(zse_session_set_scope(&b->replica, (zse_scope){0, 0}) == ZSE_OK);
    assert(zse_undo(&b->replica, 6000, moved, NULL) == ZSE_POLICY_REJECTED);
    assert(zse_session_set_scope(&a->replica, (zse_scope){0, 0}) == ZSE_OK);
    stage_rejected(a, spawn(0, 7, 1));
    stage_rejected(a, move(HOUSE, 3));
    stage_rejected(a, (zse_edit){.type = ZSE_OP_DELETE, .entity = HOUSE});
    assert(zse_undo(&a->replica, 100, moved, NULL) == ZSE_POLICY_REJECTED);
    assert(a->replica.operation_count == 2 && b->replica.operation_count == 2);
    assert(zse_session_set_scope(&a->replica, (zse_scope){7, 7}) == ZSE_OK);
    uint64_t undo;
    assert(zse_undo(&a->replica, 110, moved, &undo) == ZSE_OK);
    assert(zse_session_set_scope(&a->replica, (zse_scope){0, 0}) == ZSE_OK);
    assert(zse_redo(&a->replica, 120, undo, NULL) == ZSE_POLICY_REJECTED);
}

static void same_world(const fixture *a, const fixture *b)
{
    assert(a->replica.entity_slots == b->replica.entity_slots);
    assert(!memcmp(a->entities, b->entities,
                   a->replica.entity_slots * sizeof *a->entities));
    assert(zse_world_digest(&a->replica) == zse_world_digest(&b->replica));
}

static void same_log(const fixture *a, const fixture *b)
{
    assert(a->replica.operation_count == b->replica.operation_count);
    for (size_t i = 0; i < a->replica.operation_count; ++i)
        assert(zse_operation_equal(&a->operations[i], &b->operations[i]));
}

static int has_conflict(const fixture *f, zse_conflict_kind kind, zse_entity_id id)
{
    for (size_t i = 0; i < zse_conflict_count(&f->replica); ++i) {
        const zse_conflict *row = zse_conflict_at(&f->replica, i);
        if (row->kind == kind && row->entity == id) return 1;
    }
    return 0;
}

static double x(const fixture *f, zse_entity_id id)
{
    const zse_entity *entity = zse_world_get(&f->replica, id);
    assert(entity);
    return entity->transform.position[0];
}

static void seed(fixture *a, fixture *b, fixture *c)
{
    setup(a, 1, ZSE_PERM_ALL);
    setup(b, 2, ZSE_PERM_ALL);
    setup(c, 3, ZSE_PERM_ALL & ~ZSE_PERM_LOCK_OVERRIDE);
    (void)one(a, spawn(HOUSE, 10, 1), 10);
    zse_edit locked = spawn(LANDMARK, 10, 5);
    locked.locked = true;
    locked.lock_owner = 1;
    (void)one(a, locked, 20);
    sync(a, b);
    sync(a, c);
    same_world(a, b);
    same_world(a, c);
}

static void preview_abort(fixture *c)
{
    uint64_t before = zse_world_digest(&c->replica);
    zse_tx tx;
    assert(zse_tx_begin(&c->replica, 100, &tx) == ZSE_OK);
    for (unsigned i = 0; i < 3; ++i) {
        zse_edit edit = spawn(0, 11, 10.0 + i);
        zse_entity_id id;
        assert(zse_tx_stage(&c->replica, tx, &edit, &id) == ZSE_OK);
        assert(id);
    }
    zse_preview preview;
    assert(zse_tx_preview(&c->replica, tx, &preview) == ZSE_OK);
    assert(preview.pending_ops == 3 && !preview.conflicts);
    assert(preview.created == 3 && !preview.modified && !preview.deleted);
    assert(preview.before_digest == before && preview.after_digest != before);
    assert(zse_world_digest(&c->replica) == before);
    assert(zse_tx_abort(&c->replica, tx) == ZSE_OK);
    assert(zse_world_digest(&c->replica) == before);
}

static zse_entity_id concurrent(fixture *a, fixture *b, fixture *c,
                                uint64_t *move_a)
{
    zse_operation seed_ops[OC];
    size_t seed_count = snapshot(a, seed_ops);
    *move_a = one(a, move(HOUSE, 10), 200);
    (void)one(b, move(HOUSE, 20), 100);
    zse_tx tx;
    zse_entity_id light;
    zse_edit edit = spawn(0, 11, 30);
    assert(zse_tx_begin(&c->replica, 150, &tx) == ZSE_OK);
    assert(zse_tx_stage(&c->replica, tx, &edit, &light) == ZSE_OK);
    assert(zse_tx_commit(&c->replica, tx, NULL) == ZSE_OK);
    zse_operation da[OC], db[OC], dc[OC];
    size_t na = snapshot(a, da), nb = snapshot(b, db), nc = snapshot(c, dc);
    setup(a, 1, ZSE_PERM_ALL);
    setup(b, 2, ZSE_PERM_ALL);
    setup(c, 3, ZSE_PERM_ALL & ~ZSE_PERM_LOCK_OVERRIDE);
    deliver(&a->replica, seed_ops, seed_count);
    deliver(&b->replica, seed_ops, seed_count);
    deliver(&c->replica, seed_ops, seed_count);
    deliver(&a->replica, da, na);
    deliver(&a->replica, db, nb);
    deliver(&a->replica, dc, nc);
    deliver(&b->replica, dc, nc);
    deliver(&b->replica, db, nb);
    deliver(&b->replica, da, na);
    deliver(&c->replica, db, nb);
    deliver(&c->replica, da, na);
    deliver(&c->replica, dc, nc);
    same_world(a, b);
    same_world(a, c);
    same_log(a, b);
    same_log(a, c);
    assert(has_conflict(a, ZSE_LWW_RESOLVED, HOUSE));
    assert(has_conflict(b, ZSE_LWW_RESOLVED, HOUSE));
    assert(has_conflict(c, ZSE_LWW_RESOLVED, HOUSE));
    assert(x(a, HOUSE) == 10 && x(a, light) == 30);
    return light;
}

static void permission_undo(fixture *a, fixture *b, fixture *c,
                            uint64_t move_a, zse_entity_id light)
{
    uint64_t before = zse_world_digest(&c->replica);
    zse_tx tx;
    zse_edit edit = {.type = ZSE_OP_DELETE, .entity = LANDMARK};
    assert(zse_tx_begin(&c->replica, 300, &tx) == ZSE_OK);
    assert(zse_tx_stage(&c->replica, tx, &edit, NULL) == ZSE_POLICY_REJECTED);
    zse_preview preview;
    assert(zse_tx_preview(&c->replica, tx, &preview) == ZSE_POLICY_REJECTED);
    assert(preview.conflicts == 1 &&
           preview.items[0].kind == ZSE_CONFLICT_POLICY_REJECTED);
    assert(zse_tx_commit(&c->replica, tx, NULL) == ZSE_POLICY_REJECTED);
    assert(zse_world_digest(&c->replica) == before);
    assert(zse_tx_abort(&c->replica, tx) == ZSE_OK);
    uint64_t undo, redo;
    assert(zse_undo(&c->replica, 400, move_a, NULL) == ZSE_POLICY_REJECTED);
    assert(zse_undo(&a->replica, 400, (UINT64_C(1) << 32) | 99, NULL) == ZSE_NOT_FOUND);
    assert(zse_undo(&a->replica, 400, move_a, &undo) == ZSE_OK);
    assert(zse_undo(&a->replica, 400, move_a, NULL) == ZSE_NO_UNDO);
    assert(x(a, HOUSE) == 20 && x(a, light) == 30);
    sync(a, b);
    sync(a, c);
    same_world(a, b);
    same_world(a, c);
    assert(x(b, HOUSE) == 20 && x(c, HOUSE) == 20);
    assert(zse_world_get(&c->replica, LANDMARK)->locked);
    assert(zse_redo(&a->replica, 500, undo, &redo) == ZSE_OK);
    assert(zse_redo(&a->replica, 500, undo, NULL) == ZSE_NO_REDO);
    sync(a, b);
    sync(a, c);
    same_world(a, b);
    same_world(a, c);
    assert(x(a, HOUSE) == 10 && x(a, light) == 30);
    assert(zse_undo(&a->replica, 600, move_a, NULL) == ZSE_OK);
    sync(a, b);
    sync(a, c);
    assert(x(a, HOUSE) == 20 && x(a, light) == 30);
}

static void invalid_transform(fixture *f, double value)
{
    uint64_t before = zse_world_digest(&f->replica);
    zse_tx tx;
    assert(zse_tx_begin(&f->replica, 700, &tx) == ZSE_OK);
    zse_edit edit = move(HOUSE, value);
    assert(zse_tx_stage(&f->replica, tx, &edit, NULL) == ZSE_INVALID_TRANSFORM);
    assert(zse_tx_commit(&f->replica, tx, NULL) == ZSE_INVALID_TRANSFORM);
    assert(zse_world_digest(&f->replica) == before);
    assert(zse_tx_abort(&f->replica, tx) == ZSE_OK);
}

static void fail_closed(fixture *f)
{
    assert(!zse_world_digest(NULL));
    assert(zse_tx_begin(&f->replica, 1, NULL) == ZSE_INVALID_ARGUMENT);
    assert(zse_apply_delta(&f->replica, NULL, 1, 1) == ZSE_INVALID_ARGUMENT);
    assert(zse_session_set_scope(&f->replica, (zse_scope){7, 6}) == ZSE_INVALID_ARGUMENT);
    uint64_t before = zse_world_digest(&f->replica);
    zse_tx tx;
    assert(zse_tx_begin(&f->replica, 650, &tx) == ZSE_OK);
    assert(zse_session_set_scope(&f->replica, (zse_scope){0, 0}) == ZSE_ACTIVE);
    assert(zse_tx_commit(&f->replica, tx, NULL) == ZSE_EMPTY);
    assert(zse_tx_stage(&f->replica, tx ^ (UINT64_C(1) << 32), NULL, NULL) ==
           ZSE_STALE_HANDLE);
    assert(zse_tx_stage(&f->replica, tx, NULL, NULL) == ZSE_INVALID_ARGUMENT);
    zse_edit edit = move(0xdead, 1);
    assert(zse_tx_stage(&f->replica, tx, &edit, NULL) == ZSE_STALE_HANDLE);
    assert(zse_world_digest(&f->replica) == before);
    assert(zse_tx_abort(&f->replica, tx) == ZSE_OK);
    invalid_transform(f, NAN);
    invalid_transform(f, INFINITY);
    fixture small;
    zse_actor actor = {.replica_id = 4, .kind = ZSE_HUMAN,
        .permissions = ZSE_PERM_ALL, .scope = {0, UINT64_MAX}};
    zse_storage storage = store(&small, 1, 1, 1, 8);
    assert(zse_replica_init(&small.replica, &actor, 1000, &storage) == ZSE_OK);
    (void)one(&small, spawn(0, 1, 1), 1);
    before = zse_world_digest(&small.replica);
    assert(zse_tx_begin(&small.replica, 2, &tx) == ZSE_OK);
    edit = spawn(0, 1, 2);
    assert(zse_tx_stage(&small.replica, tx, &edit, NULL) == ZSE_CAPACITY);
    assert(zse_tx_commit(&small.replica, tx, NULL) == ZSE_CAPACITY);
    assert(zse_world_digest(&small.replica) == before);
    assert(zse_tx_abort(&small.replica, tx) == ZSE_OK);
    storage = store(&small, EC, OC, TC, CC);
    storage.next_entities = storage.entities;
    assert(zse_replica_init(&small.replica, &actor, 1000, &storage) ==
           ZSE_INVALID_ARGUMENT);
}

#include "test_edges.h"

int main(void)
{
    fixture a, b, c;
    spawn_namespace(&a, &b);
    undo_policy(&a, &b);
    compensation_before_target(&a, &b);
    seed(&a, &b, &c);
    preview_abort(&c);
    uint64_t move_a;
    zse_entity_id light = concurrent(&a, &b, &c, &move_a);
    permission_undo(&a, &b, &c, move_a, light);
    fail_closed(&a);
    export_edges(&a, &b);
    conflicting_duplicate(&a, &b);
    same_world(&a, &c);
    same_log(&a, &c);
    uint64_t digest = zse_world_digest(&a.replica);
    fprintf(stderr, "zsharededit golden=%016" PRIx64 "\n", digest);
    assert(digest == GOLDEN);
    puts("zsharededit tests ok");
    return 0;
}
