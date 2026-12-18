/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zhotload/zhotload.h"
#undef NDEBUG
#include <assert.h>
#include <stdio.h>
#include <string.h>
#define SLOTS 6
#define REVISIONS 16
#define STAGED 6
#define DEPS 16
typedef struct world {
    zhotload manager;
    zhotload_slot slots[SLOTS];
    zhotload_revision revisions[REVISIONS];
    zhotload_candidate staged[STAGED];
    zhotload_dependency dependencies[DEPS];
} world;
static zhotload_candidate make_candidate(uint64_t asset, uint64_t revision,
                                         uint8_t fill, uint64_t bytes)
{
    zhotload_candidate c = {
        .asset_id = asset, .revision_id = revision, .byte_size = bytes
    };
    memset(c.content_digest, fill, sizeof(c.content_digest));
    return c;
}
static zhotload_dependency make_dependency(const zhotload_candidate *c)
{
    zhotload_dependency d = {.asset_id = c->asset_id, .revision_id = c->revision_id};
    memcpy(d.content_digest, c->content_digest, sizeof(d.content_digest));
    return d;
}
static void init_world(world *w)
{
    memset(w, 0, sizeof(*w));
    assert(zhotload_init(&w->manager, w->slots, SLOTS, w->revisions, REVISIONS,
                         w->staged, STAGED, w->dependencies, DEPS) == ZHOTLOAD_OK);
}
static void stage(world *w, zhotload_candidate c)
{
    assert(zhotload_stage(&w->manager, &c) == ZHOTLOAD_OK);
}
static bool accept_candidate(const zhotload_candidate *c, void *context)
{
    unsigned *calls = context;
    ++*calls;
    return c->byte_size != 0;
}
static bool reject_update(const zhotload_candidate *c, void *context)
{
    unsigned *calls = context;
    ++*calls;
    return c->asset_id != 20 || c->revision_id != 3;
}
static void validate(world *w)
{
    unsigned calls = 0;
    assert(zhotload_tx_validate(&w->manager, accept_candidate, &calls) == ZHOTLOAD_OK);
    assert(calls == w->manager.staged_count);
}
static void atomic_commit_and_failed_validation(void)
{
    world w;
    init_world(&w);
    zhotload_candidate a = make_candidate(10, 1, 0x10, 100);
    zhotload_candidate b = make_candidate(20, 1, 0x20, 200);
    zhotload_dependency d = make_dependency(&b);
    a.dependencies = &d;
    a.dependency_count = 1;
    assert(zhotload_tx_begin(&w.manager) == ZHOTLOAD_OK);
    stage(&w, a);
    stage(&w, b);
    validate(&w);
    assert(zhotload_tx_commit(&w.manager, 1, 1) == ZHOTLOAD_OK);
    uint64_t initial = zhotload_table_digest(&w.manager);
    a = make_candidate(10, 2, 0x11, 101);
    b = make_candidate(20, 2, 0x21, 201);
    d = make_dependency(&b);
    a.dependencies = &d;
    a.dependency_count = 1;
    assert(zhotload_tx_begin(&w.manager) == ZHOTLOAD_OK);
    stage(&w, a);
    stage(&w, b);
    validate(&w);
    assert(zhotload_tx_commit(&w.manager, 2, 2) == ZHOTLOAD_OK);
    zhotload_view va, vb;
    assert(zhotload_lookup(&w.manager, 10, &va) == ZHOTLOAD_OK);
    assert(zhotload_lookup(&w.manager, 20, &vb) == ZHOTLOAD_OK);
    assert(va.revision_id == 2 && vb.revision_id == 2);
    assert(va.byte_size == 101 && vb.byte_size == 201);
    uint64_t before = zhotload_table_digest(&w.manager);
    assert(before != initial);
    zhotload_slot saved_slots[SLOTS];
    zhotload_revision saved_revisions[REVISIONS];
    memcpy(saved_slots, w.slots, sizeof(saved_slots));
    memcpy(saved_revisions, w.revisions, sizeof(saved_revisions));
    a = make_candidate(10, 3, 0x12, 102);
    b = make_candidate(20, 3, 0x22, 202);
    unsigned calls = 0;
    assert(zhotload_tx_begin(&w.manager) == ZHOTLOAD_OK);
    stage(&w, a);
    stage(&w, b);
    assert(zhotload_tx_validate(&w.manager, reject_update, &calls) ==
           ZHOTLOAD_ERR_VALIDATION);
    assert(calls == 2 && !w.manager.tx_active && w.manager.staged_count == 0);
    assert(zhotload_table_digest(&w.manager) == before);
    assert(memcmp(saved_slots, w.slots, sizeof(saved_slots)) == 0);
    assert(memcmp(saved_revisions, w.revisions, sizeof(saved_revisions)) == 0);
    d = make_dependency(&b);
    d.content_digest[0] ^= 1;
    a.dependencies = &d;
    a.dependency_count = 1;
    assert(zhotload_tx_begin(&w.manager) == ZHOTLOAD_OK);
    stage(&w, b);
    stage(&w, a);
    assert(zhotload_tx_validate(&w.manager, accept_candidate, &calls) ==
           ZHOTLOAD_ERR_DEPENDENCY);
    assert(zhotload_table_digest(&w.manager) == before);
    assert(memcmp(saved_revisions, w.revisions, sizeof(saved_revisions)) == 0);
    assert(zhotload_tx_begin(&w.manager) == ZHOTLOAD_OK);
    stage(&w, make_candidate(10, 4, 0x13, 103));
    assert(zhotload_tx_abort(&w.manager) == ZHOTLOAD_OK);
    assert(zhotload_table_digest(&w.manager) == before);
}
static bool try_abort(const zhotload_candidate *c, void *context)
{
    world *w = context;
    zhotload *m = &w->manager;
    assert(zhotload_tx_abort(m) == ZHOTLOAD_ERR_STATE);
    assert(zhotload_tx_validate(m, accept_candidate, &(unsigned){0}) ==
           ZHOTLOAD_ERR_STATE);
    assert(zhotload_complete_fence(m, 0) == ZHOTLOAD_ERR_STATE);
    assert(zhotload_init(m, w->slots, SLOTS, w->revisions, REVISIONS,
                         w->staged, STAGED, w->dependencies, DEPS) == ZHOTLOAD_ERR_STATE);
    return c->revision_id == 1;
}
static void validator_reentrancy(void)
{
    world w;
    init_world(&w);
    assert(zhotload_tx_begin(&w.manager) == ZHOTLOAD_OK);
    stage(&w, make_candidate(7, 1, 1, 64));
    assert(zhotload_tx_validate(&w.manager, try_abort, &w) == ZHOTLOAD_OK);
    assert(w.manager.tx_active && w.manager.tx_validated);
    assert(zhotload_tx_commit(&w.manager, 1, 1) == ZHOTLOAD_OK);
    assert(zhotload_tx_begin(&w.manager) == ZHOTLOAD_OK);
    assert(zhotload_tx_abort(&w.manager) == ZHOTLOAD_OK);
}
static void check_bad_handles(world *w, zhotload_handle reader, zhotload_handle pin)
{
    const zhotload_revision *r = &w->revisions[reader.revision_index];
    zhotload_handle stale = reader;
    ++stale.generation;
    assert(zhotload_release(&w->manager, &stale) == ZHOTLOAD_ERR_STALE);
    assert(zhotload_release(&w->manager, &pin) == ZHOTLOAD_ERR_INVALID);
    assert(zhotload_unpin(&w->manager, &reader) == ZHOTLOAD_ERR_INVALID);
    assert(r->reader_count == 1 && r->pin_count == 1);
}
static void fence_and_reference_retirement(void)
{
    world w;
    init_world(&w);
    assert(zhotload_tx_begin(&w.manager) == ZHOTLOAD_OK);
    stage(&w, make_candidate(7, 1, 0x31, 64));
    validate(&w);
    assert(zhotload_tx_commit(&w.manager, 1, 1) == ZHOTLOAD_OK);
    zhotload_view view;
    assert(zhotload_lookup(&w.manager, 7, &view) == ZHOTLOAD_OK);
    zhotload_handle reader, pin;
    assert(zhotload_acquire(&w.manager, 7, view.generation, &reader) == ZHOTLOAD_OK);
    assert(zhotload_pin(&w.manager, 7, view.generation, &pin) == ZHOTLOAD_OK);
    check_bad_handles(&w, reader, pin);
    assert(zhotload_tx_begin(&w.manager) == ZHOTLOAD_OK);
    stage(&w, make_candidate(7, 2, 0x32, 65));
    validate(&w);
    assert(zhotload_tx_commit(&w.manager, 2, 4) == ZHOTLOAD_OK);
    zhotload_revision *old = &w.revisions[reader.revision_index];
    assert(old->state == ZHOTLOAD_REV_RETIRING);
    assert(old->retired_at_frame == 2 && old->retire_fence == 4);
    check_bad_handles(&w, reader, pin);
    assert(zhotload_retiring_count(&w.manager) == 1);
    assert(zhotload_complete_fence(&w.manager, 5) == ZHOTLOAD_ERR_FENCE);
    assert(old->state == ZHOTLOAD_REV_RETIRING);
    assert(zhotload_complete_fence(&w.manager, 3) == ZHOTLOAD_OK);
    assert(zhotload_accept(&w.manager, 7) == ZHOTLOAD_OK);
    assert(zhotload_complete_fence(&w.manager, 2) == ZHOTLOAD_ERR_FENCE);
    assert(zhotload_complete_fence(&w.manager, 4) == ZHOTLOAD_OK);
    assert(old->state == ZHOTLOAD_REV_RETIRING && old->reader_count == 1);
    assert(zhotload_release(&w.manager, &reader) == ZHOTLOAD_OK);
    assert(old->state == ZHOTLOAD_REV_RETIRING && old->pin_count == 1);
    assert(zhotload_unpin(&w.manager, &pin) == ZHOTLOAD_OK);
    assert(old->state == ZHOTLOAD_REV_EMPTY && w.manager.revision_count == 1);
    assert(zhotload_retiring_count(&w.manager) == 0);
}
static void runtime_rollback(void)
{
    world w;
    init_world(&w);
    assert(zhotload_tx_begin(&w.manager) == ZHOTLOAD_OK);
    stage(&w, make_candidate(42, 1, 0x41, 400));
    validate(&w);
    assert(zhotload_tx_commit(&w.manager, 1, 1) == ZHOTLOAD_OK);
    uint64_t original = zhotload_table_digest(&w.manager);
    assert(zhotload_tx_begin(&w.manager) == ZHOTLOAD_OK);
    stage(&w, make_candidate(42, 2, 0x42, 401));
    validate(&w);
    assert(zhotload_tx_commit(&w.manager, 2, 2) == ZHOTLOAD_OK);
    assert(zhotload_table_digest(&w.manager) != original);
    zhotload_view view;
    assert(zhotload_lookup(&w.manager, 42, &view) == ZHOTLOAD_OK);
    zhotload_handle reader;
    assert(zhotload_acquire(&w.manager, 42, view.generation, &reader) == ZHOTLOAD_OK);
    assert(zhotload_can_rollback(&w.manager, 42));
    assert(zhotload_rollback(&w.manager, 42, 3, 3) == ZHOTLOAD_OK);
    assert(zhotload_lookup(&w.manager, 42, &view) == ZHOTLOAD_OK);
    assert(view.revision_id == 1 && view.byte_size == 400 && view.generation == 3);
    assert(view.content_digest[0] == 0x41);
    assert(zhotload_table_digest(&w.manager) == original);
    assert(!zhotload_can_rollback(&w.manager, 42));
    assert(zhotload_rollback(&w.manager, 42, 4, 4) == ZHOTLOAD_ERR_STATE);
    assert(zhotload_acquire(&w.manager, 42, 1, &reader) == ZHOTLOAD_ERR_STALE);
    zhotload_revision *rejected = &w.revisions[reader.revision_index];
    assert(rejected->state == ZHOTLOAD_REV_RETIRING && rejected->reader_count == 1);
    assert(zhotload_complete_fence(&w.manager, 3) == ZHOTLOAD_OK);
    assert(rejected->state == ZHOTLOAD_REV_RETIRING);
    assert(zhotload_release(&w.manager, &reader) == ZHOTLOAD_OK);
    assert(rejected->state == ZHOTLOAD_REV_EMPTY);
    assert(zhotload_accept(&w.manager, 42) == ZHOTLOAD_ERR_STATE);
}
static void held_fallback_generation(void)
{
    world w;
    init_world(&w);
    w.manager.revision_capacity = 2;
    zhotload_handle old, current, pin;
    for (uint32_t i = 1; i <= 2; ++i) {
        assert(zhotload_tx_begin(&w.manager) == ZHOTLOAD_OK);
        stage(&w, make_candidate(7, i, 1, 64));
        validate(&w);
        assert(zhotload_tx_commit(&w.manager, i, i) == ZHOTLOAD_OK);
        if (i == 1) {
            assert(zhotload_acquire(&w.manager, 7, i, &old) == ZHOTLOAD_OK);
            assert(zhotload_pin(&w.manager, 7, i, &pin) == ZHOTLOAD_OK);
        }
    }
    assert(zhotload_rollback(&w.manager, 7, 3, 3) == ZHOTLOAD_OK);
    zhotload_view view;
    assert(zhotload_lookup(&w.manager, 7, &view) == ZHOTLOAD_OK);
    assert(view.reader_count == 1 && view.pin_count == 1);
    assert(zhotload_acquire(&w.manager, 7, 1, &current) == ZHOTLOAD_ERR_STALE);
    assert(zhotload_acquire(&w.manager, 7, 3, &current) == ZHOTLOAD_OK);
    zhotload_handle stale = current;
    stale.generation = 2;
    assert(zhotload_release(&w.manager, &stale) == ZHOTLOAD_ERR_STALE);
    assert(zhotload_release(&w.manager, &old) == ZHOTLOAD_OK);
    assert(zhotload_release(&w.manager, &current) == ZHOTLOAD_OK);
    assert(zhotload_unpin(&w.manager, &pin) == ZHOTLOAD_OK);
    assert(zhotload_acquire(&w.manager, 7, 3, &current) == ZHOTLOAD_OK);
    stale.generation = 1;
    assert(zhotload_release(&w.manager, &stale) == ZHOTLOAD_ERR_STALE);
    assert(zhotload_release(&w.manager, &current) == ZHOTLOAD_OK);
}
static void deterministic_digest(void)
{
    world a, b;
    init_world(&a);
    init_world(&b);
    zhotload_candidate one = make_candidate(1, 4, 0x11, 11);
    zhotload_candidate two = make_candidate(2, 5, 0x22, 22);
    assert(zhotload_tx_begin(&a.manager) == ZHOTLOAD_OK);
    stage(&a, two);
    stage(&a, one);
    validate(&a);
    assert(zhotload_tx_commit(&a.manager, 1, 1) == ZHOTLOAD_OK);
    assert(zhotload_tx_begin(&b.manager) == ZHOTLOAD_OK);
    stage(&b, one);
    stage(&b, two);
    validate(&b);
    assert(zhotload_tx_commit(&b.manager, 1, 1) == ZHOTLOAD_OK);
    uint64_t digest = zhotload_table_digest(&a.manager);
    assert(digest == zhotload_table_digest(&b.manager));
    assert(digest == UINT64_C(0xd2aeae863f5f5a78));
    zhotload_view view;
    zhotload_handle reader;
    assert(zhotload_lookup(&a.manager, 1, &view) == ZHOTLOAD_OK);
    assert(zhotload_acquire(&a.manager, 1, view.generation, &reader) == ZHOTLOAD_OK);
    assert(zhotload_table_digest(&a.manager) == digest);
    assert(zhotload_release(&a.manager, &reader) == ZHOTLOAD_OK);
    assert(zhotload_table_digest(NULL) == 0);
    assert(zhotload_tx_begin(&b.manager) == ZHOTLOAD_OK);
    stage(&b, make_candidate(1, 6, 0x33, 33));
    validate(&b);
    assert(zhotload_tx_commit(&b.manager, 2, 2) == ZHOTLOAD_OK);
    assert(zhotload_table_digest(&b.manager) != digest);
    assert(zhotload_rollback(&b.manager, 1, 3, 3) == ZHOTLOAD_OK);
    assert(zhotload_table_digest(&b.manager) == digest);
}
static void null_and_alias_guards(void)
{
    world w;
    memset(&w, 0, sizeof(w));
    assert(zhotload_init(NULL, w.slots, SLOTS, w.revisions, REVISIONS,
                         w.staged, STAGED, w.dependencies, DEPS) == ZHOTLOAD_ERR_NULL);
    assert(zhotload_init(&w.manager, NULL, SLOTS, w.revisions, REVISIONS,
                         w.staged, STAGED, w.dependencies, DEPS) == ZHOTLOAD_ERR_NULL);
    assert(zhotload_init(&w.manager, w.slots, 0, w.revisions, REVISIONS,
                         w.staged, STAGED, w.dependencies, DEPS) == ZHOTLOAD_ERR_CAPACITY);
    assert(zhotload_init(&w.manager, w.slots, SIZE_MAX, w.revisions, REVISIONS,
                         w.staged, STAGED, w.dependencies, DEPS) == ZHOTLOAD_ERR_OVERFLOW);
    assert(zhotload_init(&w.manager, w.slots, SLOTS, w.revisions, REVISIONS,
                         w.staged, STAGED, NULL, 1) == ZHOTLOAD_ERR_NULL);
    assert(zhotload_init(&w.manager, w.slots, SLOTS,
                         (zhotload_revision *)(void *)w.slots, REVISIONS,
                         w.staged, STAGED, w.dependencies, DEPS) == ZHOTLOAD_ERR_ALIAS);
    init_world(&w);
    zhotload_candidate c = make_candidate(1, 1, 1, 1);
    assert(zhotload_stage(&w.manager, NULL) == ZHOTLOAD_ERR_NULL);
    assert(zhotload_tx_begin(&w.manager) == ZHOTLOAD_OK);
    assert(zhotload_tx_begin(&w.manager) == ZHOTLOAD_ERR_STATE);
    assert(zhotload_tx_validate(&w.manager, NULL, NULL) == ZHOTLOAD_ERR_NULL);
    w.staged[0] = c;
    assert(zhotload_stage(&w.manager, &w.staged[0]) == ZHOTLOAD_ERR_ALIAS);
    assert(zhotload_lookup(&w.manager, 1, NULL) == ZHOTLOAD_ERR_NULL);
    assert(zhotload_lookup(&w.manager, 1,
        (zhotload_view *)(void *)&w.manager) == ZHOTLOAD_ERR_ALIAS);
    assert(zhotload_acquire(&w.manager, 1, 1, NULL) == ZHOTLOAD_ERR_NULL);
    assert(zhotload_release(NULL, NULL) == ZHOTLOAD_ERR_NULL);
    assert(zhotload_tx_abort(&w.manager) == ZHOTLOAD_OK);
    assert(zhotload_tx_abort(&w.manager) == ZHOTLOAD_ERR_STATE);
}
static void duplicate_and_dependency_guards(void)
{
    world w;
    init_world(&w);
    zhotload_candidate c = make_candidate(1, 1, 1, 1);
    zhotload_dependency d = make_dependency(&c);
    c.dependencies = &d;
    c.dependency_count = 1;
    assert(zhotload_tx_begin(&w.manager) == ZHOTLOAD_OK);
    assert(zhotload_stage(&w.manager, &c) == ZHOTLOAD_ERR_DEPENDENCY);
    c = make_candidate(1, 1, 1, 1);
    assert(zhotload_stage(&w.manager, &c) == ZHOTLOAD_OK);
    assert(zhotload_stage(&w.manager, &c) == ZHOTLOAD_ERR_DUPLICATE);
    assert(zhotload_tx_validate(&w.manager, accept_candidate, &(unsigned){0}) ==
           ZHOTLOAD_OK);
    assert(zhotload_tx_commit(&w.manager, 1, 1) == ZHOTLOAD_OK);
    assert(zhotload_tx_begin(&w.manager) == ZHOTLOAD_OK);
    assert(zhotload_stage(&w.manager, &c) == ZHOTLOAD_ERR_DUPLICATE);
    c = make_candidate(2, 1, 2, 2);
    d.asset_id = 99;
    d.revision_id = 1;
    c.dependencies = &d;
    c.dependency_count = 1;
    stage(&w, c);
    assert(zhotload_tx_validate(&w.manager, accept_candidate, &(unsigned){0}) ==
           ZHOTLOAD_ERR_DEPENDENCY);
    zhotload_dependency pair[2] = {d, d};
    c.dependencies = pair;
    c.dependency_count = 2;
    assert(zhotload_tx_begin(&w.manager) == ZHOTLOAD_OK);
    assert(zhotload_stage(&w.manager, &c) == ZHOTLOAD_ERR_DUPLICATE);
    pair[1].asset_id = 98;
    assert(zhotload_stage(&w.manager, &c) == ZHOTLOAD_OK);
    assert(zhotload_tx_abort(&w.manager) == ZHOTLOAD_OK);
    assert(zhotload_tx_begin(&w.manager) == ZHOTLOAD_OK);
    c.dependency_count = SIZE_MAX;
    assert(zhotload_stage(&w.manager, &c) == ZHOTLOAD_ERR_OVERFLOW);
    assert(zhotload_tx_abort(&w.manager) == ZHOTLOAD_OK);
}
static void capacity_and_overflow_guards(void)
{
    world w;
    memset(&w, 0, sizeof(w));
    assert(zhotload_init(&w.manager, w.slots, 1, w.revisions, 1,
                         w.staged, 1, w.dependencies, 2) == ZHOTLOAD_OK);
    zhotload_candidate c = make_candidate(1, 1, 1, 1);
    assert(zhotload_tx_begin(&w.manager) == ZHOTLOAD_OK);
    stage(&w, c);
    assert(zhotload_stage(&w.manager, &c) == ZHOTLOAD_ERR_CAPACITY);
    assert(zhotload_tx_validate(&w.manager, accept_candidate, &(unsigned){0}) ==
           ZHOTLOAD_OK);
    assert(zhotload_tx_commit(&w.manager, 1, 1) == ZHOTLOAD_OK);
    uint64_t before = zhotload_table_digest(&w.manager);
    c = make_candidate(1, 2, 2, 2);
    assert(zhotload_tx_begin(&w.manager) == ZHOTLOAD_OK);
    stage(&w, c);
    assert(zhotload_tx_validate(&w.manager, accept_candidate, &(unsigned){0}) ==
           ZHOTLOAD_OK);
    assert(zhotload_tx_commit(&w.manager, 2, 2) == ZHOTLOAD_ERR_CAPACITY);
    assert(zhotload_table_digest(&w.manager) == before);
    assert(zhotload_tx_abort(&w.manager) == ZHOTLOAD_OK);
    w.manager.revision_capacity = 2;
    w.slots[0].generation = UINT32_MAX;
    assert(zhotload_tx_begin(&w.manager) == ZHOTLOAD_OK);
    stage(&w, c);
    assert(zhotload_tx_validate(&w.manager, accept_candidate, &(unsigned){0}) ==
           ZHOTLOAD_OK);
    assert(zhotload_tx_commit(&w.manager, 2, 2) == ZHOTLOAD_ERR_OVERFLOW);
    assert(zhotload_tx_abort(&w.manager) == ZHOTLOAD_OK);
    w.slots[0].generation = 1;
    zhotload_handle handle;
    w.revisions[w.slots[0].active_revision].reader_count = UINT32_MAX;
    assert(zhotload_acquire(&w.manager, 1, 1, &handle) == ZHOTLOAD_ERR_OVERFLOW);
    w.revisions[w.slots[0].active_revision].reader_count = 0;
    memset(&w, 0, sizeof(w));
    assert(zhotload_init(&w.manager, w.slots, 1, w.revisions, 2,
                         w.staged, 2, w.dependencies, 2) == ZHOTLOAD_OK);
    assert(zhotload_tx_begin(&w.manager) == ZHOTLOAD_OK);
    stage(&w, make_candidate(1, 1, 1, 1));
    stage(&w, make_candidate(2, 1, 2, 2));
    validate(&w);
    assert(zhotload_tx_commit(&w.manager, 1, 1) == ZHOTLOAD_ERR_CAPACITY);
    assert(w.manager.slot_count == 0 && w.manager.revision_count == 0);
}
int main(void)
{
    atomic_commit_and_failed_validation();
    validator_reentrancy();
    held_fallback_generation();
    fence_and_reference_retirement();
    runtime_rollback();
    deterministic_digest();
    null_and_alias_guards();
    duplicate_and_dependency_guards();
    capacity_and_overflow_guards();
    puts("zhotload tests passed");
    return 0;
}
