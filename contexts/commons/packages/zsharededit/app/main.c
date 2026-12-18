/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#undef NDEBUG
#include <assert.h>
#include "zsharededit/zsharededit.h"
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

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

static void setup(fixture *f, uint64_t id, uint32_t permissions)
{
    zse_storage storage = {.entities = f->entities, .next_entities = f->next_entities,
        .operations = f->operations, .next_operations = f->next_operations,
        .staged_operations = f->staged, .conflicts = f->conflicts,
        .next_conflicts = f->next_conflicts, .disabled = f->disabled,
        .edit_entities = f->edit_entities, .edit_staging = f->edit_staging,
        .edit_staged_change = &f->staged_change, .edit_journal_change = &f->journal_change,
        .edit_journal = &f->journal, .entity_capacity = EC, .operation_capacity = OC,
        .transaction_capacity = TC, .conflict_capacity = CC};
    zse_actor actor = {.replica_id = id, .kind = id == 3 ? ZSE_AI_AGENT : ZSE_HUMAN,
        .permissions = permissions, .scope = {0, UINT64_MAX}};
    assert(zse_replica_init(&f->replica, &actor, 1000, &storage) == ZSE_OK);
}

static zse_edit spawn(zse_entity_id id, uint64_t cell, double x)
{
    zse_edit edit = {.type = ZSE_OP_SPAWN, .entity = id, .cell = cell,
        .transform = zwe_transform_identity(), .property = 7};
    edit.transform.position[0] = x;
    return edit;
}

static zse_edit move(double x)
{
    zse_edit edit = {.type = ZSE_OP_SET_TRANSFORM, .entity = HOUSE,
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

static size_t snapshot(fixture *f, zse_operation *out)
{
    size_t count;
    assert(zse_export_delta(&f->replica, (zcrdt_hlc){0}, out, OC, &count) == ZSE_OK);
    return count;
}

static void deliver(fixture *to, const zse_operation *ops, size_t count)
{
    assert(zse_apply_delta(&to->replica, ops, count, 5000) == ZSE_OK);
    assert(zse_apply_delta(&to->replica, ops, count, 5000) == ZSE_OK);
}

static void sync(fixture *from, fixture *to)
{
    zse_operation ops[OC];
    size_t count = snapshot(from, ops);
    deliver(to, ops, count);
}

static double x(fixture *f, zse_entity_id id)
{
    const zse_entity *entity = zse_world_get(&f->replica, id);
    assert(entity);
    return entity->transform.position[0];
}

static void converge(fixture *a, fixture *b, fixture *c)
{
    assert(zse_world_digest(&a->replica) == zse_world_digest(&b->replica));
    assert(zse_world_digest(&a->replica) == zse_world_digest(&c->replica));
    assert(a->replica.operation_count == b->replica.operation_count);
    assert(a->replica.operation_count == c->replica.operation_count);
}

static void replicated_undo_policy(fixture *author, fixture *receiver)
{
    setup(author, 1, ZSE_PERM_ALL);
    setup(receiver, 2, ZSE_PERM_ALL);
    (void)one(author, spawn(HOUSE, 7, 1), 10);
    const zse_edit deletion = {.type = ZSE_OP_DELETE, .entity = HOUSE};
    uint64_t deleted = one(author, deletion, 20);
    uint64_t undo;
    assert(zse_undo(&author->replica, 30, deleted, &undo) == ZSE_OK);
    assert(zse_world_get(&author->replica, HOUSE));
    zse_operation ops[OC];
    assert(snapshot(author, ops) == 3);
    ops[2].actor.permissions = ZSE_PERM_UNDO;
    deliver(receiver, &ops[2], 1);
    assert(!zse_conflict_count(&receiver->replica));
    deliver(receiver, ops, 2);
    assert(!zse_world_get(&receiver->replica, HOUSE));
    assert(zse_conflict_count(&receiver->replica) == 1);
    assert(zse_conflict_at(&receiver->replica, 0)->kind == ZSE_CONFLICT_POLICY_REJECTED);

    assert(zse_redo(&author->replica, 40, undo, NULL) == ZSE_OK);
    assert(!zse_world_get(&author->replica, HOUSE));
    assert(snapshot(author, ops) == 4);
    ops[3].actor.scope = (zse_scope){0, 0};
    setup(receiver, 2, ZSE_PERM_ALL);
    deliver(receiver, &ops[3], 1);
    deliver(receiver, &ops[1], 2);
    assert(!zse_conflict_count(&receiver->replica));
    deliver(receiver, ops, 1);
    assert(zse_world_get(&receiver->replica, HOUSE));
    assert(zse_conflict_count(&receiver->replica) == 1);
    assert(zse_conflict_at(&receiver->replica, 0)->kind == ZSE_CONFLICT_POLICY_REJECTED);
}

int main(void)
{
    fixture a, b, c;
    replicated_undo_policy(&a, &b);
    setup(&a, 1, ZSE_PERM_ALL);
    setup(&b, 2, ZSE_PERM_ALL);
    setup(&c, 3, ZSE_PERM_ALL & ~ZSE_PERM_LOCK_OVERRIDE);
    (void)one(&a, spawn(HOUSE, 10, 1), 10);
    zse_edit edit = spawn(LANDMARK, 10, 5);
    edit.locked = true;
    edit.lock_owner = 1;
    (void)one(&a, edit, 20);
    sync(&a, &b);
    sync(&a, &c);

    uint64_t before = zse_world_digest(&c.replica);
    zse_tx tx;
    assert(zse_tx_begin(&c.replica, 100, &tx) == ZSE_OK);
    for (unsigned i = 0; i < 3; ++i) {
        edit = spawn(0, 11, 10.0 + i);
        assert(zse_tx_stage(&c.replica, tx, &edit, NULL) == ZSE_OK);
    }
    zse_preview preview;
    assert(zse_tx_preview(&c.replica, tx, &preview) == ZSE_OK);
    assert(preview.pending_ops == 3 && !preview.conflicts);
    assert(zse_tx_abort(&c.replica, tx) == ZSE_OK);
    assert(zse_world_digest(&c.replica) == before);
    printf("preview pending=%zu conflicts=%zu abort=exact\n",
           preview.pending_ops, preview.conflicts);

    zse_operation seed_ops[OC];
    size_t seed_count = snapshot(&a, seed_ops);
    uint64_t move_a = one(&a, move(10), 200);
    (void)one(&b, move(20), 100);
    assert(zse_tx_begin(&c.replica, 150, &tx) == ZSE_OK);
    edit = spawn(0, 11, 30);
    zse_entity_id light;
    assert(zse_tx_stage(&c.replica, tx, &edit, &light) == ZSE_OK);
    assert(zse_tx_commit(&c.replica, tx, NULL) == ZSE_OK);
    zse_operation da[OC], db[OC], dc[OC];
    size_t na = snapshot(&a, da), nb = snapshot(&b, db), nc = snapshot(&c, dc);
    setup(&a, 1, ZSE_PERM_ALL);
    setup(&b, 2, ZSE_PERM_ALL);
    setup(&c, 3, ZSE_PERM_ALL & ~ZSE_PERM_LOCK_OVERRIDE);
    deliver(&a, seed_ops, seed_count);
    deliver(&b, seed_ops, seed_count);
    deliver(&c, seed_ops, seed_count);
    deliver(&a, da, na); deliver(&a, db, nb); deliver(&a, dc, nc);
    deliver(&b, dc, nc); deliver(&b, db, nb); deliver(&b, da, na);
    deliver(&c, db, nb); deliver(&c, da, na); deliver(&c, dc, nc);
    converge(&a, &b, &c);
    assert(zse_conflict_count(&a.replica) && x(&a, HOUSE) == 10);
    printf("converge digest=%016" PRIx64 " conflicts=%zu\n",
           zse_world_digest(&a.replica), zse_conflict_count(&a.replica));

    before = zse_world_digest(&c.replica);
    assert(zse_tx_begin(&c.replica, 300, &tx) == ZSE_OK);
    edit = (zse_edit){.type = ZSE_OP_DELETE, .entity = LANDMARK};
    assert(zse_tx_stage(&c.replica, tx, &edit, NULL) == ZSE_POLICY_REJECTED);
    assert(zse_tx_preview(&c.replica, tx, &preview) == ZSE_POLICY_REJECTED);
    assert(preview.items[0].kind == ZSE_CONFLICT_POLICY_REJECTED);
    assert(zse_tx_commit(&c.replica, tx, NULL) == ZSE_POLICY_REJECTED);
    assert(zse_world_digest(&c.replica) == before);
    assert(zse_tx_abort(&c.replica, tx) == ZSE_OK);

    uint64_t undo;
    assert(zse_undo(&a.replica, 400, move_a, &undo) == ZSE_OK);
    sync(&a, &b); sync(&a, &c);
    converge(&a, &b, &c);
    assert(x(&a, HOUSE) == 20 && x(&a, light) == 30);
    assert(zse_redo(&a.replica, 500, undo, NULL) == ZSE_OK);
    sync(&a, &b); sync(&a, &c);
    converge(&a, &b, &c);
    assert(x(&a, HOUSE) == 10 && x(&a, light) == 30);
    assert(zse_undo(&a.replica, 600, move_a, NULL) == ZSE_OK);
    sync(&a, &b); sync(&a, &c);
    converge(&a, &b, &c);

    assert(zse_tx_begin(&a.replica, 650, &tx) == ZSE_OK);
    edit = move(NAN);
    assert(zse_tx_stage(&a.replica, tx, &edit, NULL) == ZSE_INVALID_TRANSFORM);
    assert(zse_tx_abort(&a.replica, tx) == ZSE_OK);
    uint64_t digest = zse_world_digest(&a.replica);
    assert(digest == GOLDEN);
    printf("golden=%016" PRIx64 "\n", digest);
    return 0;
}
