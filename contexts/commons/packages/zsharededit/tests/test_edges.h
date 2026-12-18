/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZSHAREDEDIT_TEST_EDGES_H
#define ZSHAREDEDIT_TEST_EDGES_H

static void compensation_before_target(fixture *author, fixture *receiver)
{
    setup(author, 1, ZSE_PERM_ALL);
    setup(receiver, 2, ZSE_PERM_ALL);
    (void)one(author, spawn(HOUSE, 7, 1), 10);
    uint64_t target = one(author, move(HOUSE, 2), 20);
    assert(zse_undo(&author->replica, 30, target, NULL) == ZSE_OK);
    zse_operation ops[OC];
    assert(snapshot(author, ops) == 3);
    deliver(&receiver->replica, ops, 1);
    deliver(&receiver->replica, &ops[2], 1);
    assert(x(receiver, HOUSE) == 1 && !zse_conflict_count(&receiver->replica));
    deliver(&receiver->replica, &ops[1], 1);
    assert(x(receiver, HOUSE) == 1);
    same_world(author, receiver);
    same_log(author, receiver);
}

static void export_edges(fixture *f, const fixture *peer)
{
    zse_operation ops[OC];
    size_t n = snapshot(f, ops), count;
    assert(zse_export_delta(&f->replica, ops[n - 1].stamp, NULL, 0, &count) == ZSE_OK);
    assert(!count);
    assert(zse_export_delta(&f->replica, (zcrdt_hlc){0}, NULL, 0, &count) == ZSE_CAPACITY);
    assert(count == n);
    zcrdt_hlc clock = f->replica.clock.clock;
    assert(zse_export_delta(&f->replica, (zcrdt_hlc){0}, &f->operations[1], OC - 1,
                            &count) == ZSE_INVALID_ARGUMENT);
    assert(!zcrdt_hlc_cmp(clock, f->replica.clock.clock));
    same_world(f, peer);
    same_log(f, peer);
}

static void conflicting_duplicate(fixture *f, fixture *peer)
{
    size_t n = f->replica.operation_count;
    (void)one(peer, move(HOUSE, 99), 5100);
    zse_operation ops[OC];
    assert(snapshot(peer, ops) == n + 1);
    zse_operation bad = ops[0];
    bad.edit.property ^= 1;
    const zse_operation delta[] = {ops[n], bad};
    uint64_t before = zse_world_digest(&f->replica);
    zcrdt_hlc clock = f->replica.clock.clock;
    assert(zse_apply_delta(&f->replica, delta, 2, 6000) == ZSE_INVALID_ARGUMENT);
    assert(zse_world_digest(&f->replica) == before);
    assert(!zcrdt_hlc_cmp(clock, f->replica.clock.clock));
}

#endif
