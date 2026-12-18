/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#undef NDEBUG
#include <assert.h>

#include "zworldedit/zworldedit.h"
#include <float.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

enum { EC = 8, TC = 8, CC = 64, JC = 16 };

typedef struct {
    zwe_world world;
    zwe_entity entities[EC], staging[EC];
    zwe_change staged[TC], changes[CC];
    zwe_journal_entry journal[JC];
} fixture;

static zwe_status init_n(fixture *f, uint32_t ec, uint32_t tc,
                         uint32_t cc, uint32_t jc)
{
    return zwe_world_init(&f->world, f->entities, ec, f->staging,
                          f->staged, tc, f->changes, cc, f->journal, jc);
}

static void setup(fixture *f)
{
    assert(init_n(f, EC, TC, CC, JC) == ZWE_OK);
}

static zwe_op edit(zwe_op_type type, zwe_handle entity)
{
    zwe_op op = {0};
    op.type = type;
    op.entity = entity;
    return op;
}

static zwe_op create(zwe_handle parent, double x)
{
    zwe_op op = edit(ZWE_CREATE, ZWE_ROOT);
    op.parent = parent;
    op.transform = zwe_transform_identity();
    op.transform.position[0] = x;
    op.asset.hash[0] = 3;
    op.tags = 7;
    return op;
}

static zwe_op tags(zwe_handle entity, uint64_t value)
{
    zwe_op op = edit(ZWE_SET_TAGS, entity);
    op.tags = value;
    return op;
}

static zwe_handle one(fixture *f, zwe_op op)
{
    zwe_handle handle = ZWE_ROOT;
    assert(zwe_tx_begin(&f->world) == ZWE_OK);
    assert(zwe_tx_add(&f->world, &op, &handle) == ZWE_OK);
    assert(zwe_tx_commit(&f->world) == ZWE_OK);
    return handle;
}

static void test_atomic_failure(void)
{
    fixture f;
    setup(&f);
    uint64_t initial = zwe_world_digest(&f.world);
    assert(initial == UINT64_C(14695981039346656037));
    assert(zwe_tx_begin(&f.world) == ZWE_OK);
    zwe_op a = create(ZWE_ROOT, 1.0);
    zwe_handle ha, hb;
    assert(zwe_tx_add(&f.world, &a, &ha) == ZWE_OK);
    zwe_op b = create(ha, 2.0);
    assert(zwe_tx_add(&f.world, &b, &hb) == ZWE_OK);
    zwe_preview preview;
    assert(zwe_tx_preview(&f.world, &preview) == ZWE_OK);
    assert(preview.created == 2 && preview.modified == 0 && preview.deleted == 0);
    assert(preview.before_digest == initial && preview.after_digest != initial);
    assert(zwe_world_digest(&f.world) == initial);
    assert(zwe_world_entity_count(&f.world) == 0);
    zwe_op bad = tags(ha ^ (UINT64_C(1) << 32), 9);
    assert(zwe_tx_add(&f.world, &bad, NULL) == ZWE_STALE_HANDLE);
    assert(zwe_tx_preview(&f.world, &preview) == ZWE_STALE_HANDLE);
    assert(preview.failed_op == 2 && preview.created == 0);
    assert(zwe_tx_commit(&f.world) == ZWE_STALE_HANDLE);
    assert(zwe_world_digest(&f.world) == initial);
    assert(zwe_world_entity_count(&f.world) == 0);
    assert(f.world.journal_len == 0 && f.world.change_count == 0);
    assert(zwe_tx_abort(&f.world) == ZWE_OK);
    assert(zwe_world_digest(&f.world) == initial);
    assert(zwe_undo(&f.world) == ZWE_NO_UNDO);
}

static void test_cycle_rejection(void)
{
    fixture f;
    setup(&f);
    zwe_handle a = one(&f, create(ZWE_ROOT, 1));
    zwe_handle b = one(&f, create(ZWE_ROOT, 2));
    zwe_handle c = one(&f, create(ZWE_ROOT, 3));
    assert(zwe_tx_begin(&f.world) == ZWE_OK);
    zwe_op op = edit(ZWE_SET_PARENT, b);
    op.parent = a;
    assert(zwe_tx_add(&f.world, &op, NULL) == ZWE_OK);
    op = edit(ZWE_SET_PARENT, c);
    op.parent = b;
    assert(zwe_tx_add(&f.world, &op, NULL) == ZWE_OK);
    assert(zwe_tx_commit(&f.world) == ZWE_OK);
    uint64_t before = zwe_world_digest(&f.world);
    assert(zwe_tx_begin(&f.world) == ZWE_OK);
    op = edit(ZWE_SET_PARENT, a);
    op.parent = c;
    assert(zwe_tx_add(&f.world, &op, NULL) == ZWE_PARENT_CYCLE);
    assert(zwe_tx_commit(&f.world) == ZWE_PARENT_CYCLE);
    assert(zwe_tx_abort(&f.world) == ZWE_OK);
    assert(zwe_world_digest(&f.world) == before);
    assert(zwe_tx_begin(&f.world) == ZWE_OK);
    op.parent = a;
    assert(zwe_tx_add(&f.world, &op, NULL) == ZWE_PARENT_CYCLE);
    assert(zwe_tx_abort(&f.world) == ZWE_OK);
    assert(zwe_tx_begin(&f.world) == ZWE_OK);
    op = edit(ZWE_DELETE, a);
    assert(zwe_tx_add(&f.world, &op, NULL) == ZWE_HAS_CHILDREN);
    assert(zwe_tx_abort(&f.world) == ZWE_OK);
    assert(zwe_world_digest(&f.world) == before);
}

static void test_undo_redo(void)
{
    fixture f;
    setup(&f);
    uint64_t d0 = zwe_world_digest(&f.world);
    assert(zwe_tx_begin(&f.world) == ZWE_OK);
    zwe_handle a, b;
    zwe_op op = create(ZWE_ROOT, 1);
    assert(zwe_tx_add(&f.world, &op, &a) == ZWE_OK);
    op = create(a, 2);
    assert(zwe_tx_add(&f.world, &op, &b) == ZWE_OK);
    assert(zwe_tx_add(&f.world, &(zwe_op){.type = ZWE_SET_TAGS,
                      .entity = a, .tags = 9}, NULL) == ZWE_OK);
    assert(zwe_tx_commit(&f.world) == ZWE_OK);
    uint64_t d1 = zwe_world_digest(&f.world);
    zwe_entity first[EC], second[EC];
    memcpy(first, f.entities, sizeof first);
    assert(zwe_tx_begin(&f.world) == ZWE_OK);
    op = edit(ZWE_SET_TRANSFORM, a);
    op.transform = zwe_transform_identity();
    op.transform.position[2] = -4.5;
    assert(zwe_tx_add(&f.world, &op, NULL) == ZWE_OK);
    op = edit(ZWE_BIND_ASSET, b);
    op.asset.hash[31] = 255;
    assert(zwe_tx_add(&f.world, &op, NULL) == ZWE_OK);
    assert(zwe_tx_add(&f.world, &(zwe_op){.type = ZWE_SET_TAGS,
                      .entity = b, .tags = 22}, NULL) == ZWE_OK);
    zwe_preview preview;
    assert(zwe_tx_preview(&f.world, &preview) == ZWE_OK);
    assert(preview.created == 0 && preview.modified == 2 && preview.deleted == 0);
    assert(zwe_tx_commit(&f.world) == ZWE_OK);
    uint64_t d2 = zwe_world_digest(&f.world);
    memcpy(second, f.entities, sizeof second);
    assert(d0 != d1 && d1 != d2 && d0 != d2);
    for (unsigned i = 0; i < 3; ++i) {
        assert(zwe_undo(&f.world) == ZWE_OK);
        assert(zwe_world_digest(&f.world) == d1);
        assert(!memcmp(first, f.entities, sizeof first));
        assert(zwe_undo(&f.world) == ZWE_OK);
        assert(zwe_world_digest(&f.world) == d0);
        assert(zwe_redo(&f.world) == ZWE_OK);
        assert(zwe_world_digest(&f.world) == d1);
        assert(zwe_redo(&f.world) == ZWE_OK);
        assert(zwe_world_digest(&f.world) == d2);
        assert(!memcmp(second, f.entities, sizeof second));
    }
    assert(zwe_undo(&f.world) == ZWE_OK && zwe_undo(&f.world) == ZWE_OK);
    assert(zwe_undo(&f.world) == ZWE_NO_UNDO);
    assert(zwe_redo(&f.world) == ZWE_OK && zwe_redo(&f.world) == ZWE_OK);
    assert(zwe_redo(&f.world) == ZWE_NO_REDO);
}

static void test_stale_handle(void)
{
    fixture f;
    setup(&f);
    zwe_handle old = one(&f, create(ZWE_ROOT, 1));
    assert(zwe_tx_begin(&f.world) == ZWE_OK);
    zwe_op op = edit(ZWE_DELETE, old);
    assert(zwe_tx_add(&f.world, &op, NULL) == ZWE_OK);
    zwe_preview preview;
    assert(zwe_tx_preview(&f.world, &preview) == ZWE_OK);
    assert(preview.deleted == 1 && preview.created == 0);
    assert(zwe_tx_commit(&f.world) == ZWE_OK);
    zwe_handle fresh = one(&f, create(ZWE_ROOT, 4));
    assert(old != fresh && (uint32_t)old == (uint32_t)fresh);
    assert(!zwe_world_get(&f.world, old));
    assert(zwe_world_get(&f.world, fresh));
    uint64_t before = zwe_world_digest(&f.world);
    assert(zwe_tx_begin(&f.world) == ZWE_OK);
    op = tags(old, 100);
    assert(zwe_tx_add(&f.world, &op, NULL) == ZWE_STALE_HANDLE);
    assert(zwe_tx_abort(&f.world) == ZWE_OK);
    assert(zwe_world_digest(&f.world) == before);
    assert(zwe_undo(&f.world) == ZWE_OK && zwe_undo(&f.world) == ZWE_OK);
    assert(zwe_world_get(&f.world, old));
    assert(zwe_redo(&f.world) == ZWE_OK && zwe_redo(&f.world) == ZWE_OK);
    assert(!zwe_world_get(&f.world, old));
    assert(zwe_world_get(&f.world, fresh));
}

static void reject_transform(fixture *f, zwe_transform transform)
{
    uint64_t before = zwe_world_digest(&f->world);
    zwe_op op = create(ZWE_ROOT, 0);
    op.transform = transform;
    assert(zwe_tx_begin(&f->world) == ZWE_OK);
    assert(zwe_tx_add(&f->world, &op, NULL) == ZWE_INVALID_TRANSFORM);
    assert(zwe_tx_abort(&f->world) == ZWE_OK);
    assert(zwe_world_digest(&f->world) == before);
}

static void test_transform_guards(void)
{
    fixture f;
    setup(&f);
    zwe_transform t = zwe_transform_identity();
    assert(zwe_transform_valid(&t));
    assert(!zwe_transform_valid(NULL));
    t.position[1] = NAN;
    reject_transform(&f, t);
    t = zwe_transform_identity();
    t.position[2] = INFINITY;
    reject_transform(&f, t);
    t = zwe_transform_identity();
    t.scale[0] = 0;
    reject_transform(&f, t);
    t.scale[0] = -1;
    reject_transform(&f, t);
    t = zwe_transform_identity();
    t.quaternion[0] = INFINITY;
    reject_transform(&f, t);
    t = zwe_transform_identity();
    t.quaternion[3] = 0;
    reject_transform(&f, t);
    t = zwe_transform_identity();
    t.quaternion[0] = DBL_MAX;
    reject_transform(&f, t);
    t = (zwe_transform){.quaternion = {.5, .5, .5, .5}, .scale = {1, 1, 1}};
    assert(zwe_transform_valid(&t));
}

static void test_null_alias_capacity(void)
{
    fixture f;
    assert(zwe_world_init(NULL, f.entities, EC, f.staging, f.staged, TC,
                          f.changes, CC, f.journal, JC) == ZWE_INVALID_ARGUMENT);
    assert(zwe_world_init(&f.world, NULL, EC, f.staging, f.staged, TC,
                          f.changes, CC, f.journal, JC) == ZWE_INVALID_ARGUMENT);
    assert(init_n(&f, 0, TC, CC, JC) == ZWE_CAPACITY);
    assert(init_n(&f, EC, TC, TC, JC) == ZWE_OK);
    assert(init_n(&f, EC, CC + 1, CC, JC) == ZWE_CAPACITY);
    assert(zwe_world_init(&f.world, f.entities, EC, f.entities, f.staged, TC,
                          f.changes, CC, f.journal, JC) == ZWE_INVALID_ARGUMENT);
    assert(zwe_world_init(&f.world, f.entities, EC, f.staging, f.staged, TC,
                          f.staged, CC, f.journal, JC) == ZWE_INVALID_ARGUMENT);
    setup(&f);
    assert(!zwe_world_digest(NULL) && !zwe_world_entity_count(NULL));
    assert(!zwe_world_get(NULL, ZWE_ROOT));
    assert(zwe_tx_add(&f.world, NULL, NULL) == ZWE_INVALID_ARGUMENT);
    assert(zwe_tx_preview(&f.world, NULL) == ZWE_INVALID_ARGUMENT);
    assert(zwe_tx_begin(&f.world) == ZWE_OK);
    assert(zwe_tx_begin(&f.world) == ZWE_ACTIVE);
    zwe_op op = create(ZWE_ROOT, 0);
    assert(zwe_tx_add(&f.world, &op, (zwe_handle *)f.entities) ==
           ZWE_INVALID_ARGUMENT);
    assert(zwe_tx_preview(&f.world, (zwe_preview *)f.entities) ==
           ZWE_INVALID_ARGUMENT);
    assert(zwe_tx_abort(&f.world) == ZWE_OK);
    assert(zwe_tx_abort(&f.world) == ZWE_NOT_ACTIVE);
    assert(zwe_tx_commit(&f.world) == ZWE_NOT_ACTIVE);
    assert(zwe_undo(&f.world) == ZWE_NO_UNDO);
    assert(zwe_redo(&f.world) == ZWE_NO_REDO);
    assert(init_n(&f, 2, 1, 2, 1) == ZWE_OK);
    assert(zwe_tx_begin(&f.world) == ZWE_OK);
    assert(zwe_tx_add(&f.world, &op, NULL) == ZWE_OK);
    assert(zwe_tx_add(&f.world, &op, NULL) == ZWE_CAPACITY);
    assert(f.world.failed_op == 1);
    assert(zwe_tx_abort(&f.world) == ZWE_OK);
    assert(zwe_world_entity_count(&f.world) == 0);
    assert(init_n(&f, 1, 2, 2, 2) == ZWE_OK);
    (void)one(&f, op);
    assert(zwe_tx_begin(&f.world) == ZWE_OK);
    assert(zwe_tx_add(&f.world, &op, NULL) == ZWE_CAPACITY);
    assert(zwe_tx_abort(&f.world) == ZWE_OK);
    assert(zwe_world_entity_count(&f.world) == 1);
}

static void test_journal_wrap_and_generation_limit(void)
{
    fixture f;
    assert(init_n(&f, 1, 2, 2, 1) == ZWE_OK);
    uint64_t d0 = zwe_world_digest(&f.world);
    zwe_handle h = one(&f, create(ZWE_ROOT, 1));
    uint64_t d1 = zwe_world_digest(&f.world);
    (void)one(&f, tags(h, 88));
    uint64_t d2 = zwe_world_digest(&f.world);
    assert(f.world.journal_len == 1 && f.world.change_count == 1);
    assert(zwe_undo(&f.world) == ZWE_OK);
    assert(zwe_world_digest(&f.world) == d1 && d0 != d1);
    assert(zwe_undo(&f.world) == ZWE_NO_UNDO);
    assert(zwe_redo(&f.world) == ZWE_OK);
    assert(zwe_world_digest(&f.world) == d2);
    assert(zwe_undo(&f.world) == ZWE_OK);
    (void)one(&f, tags(h, 99));
    assert(zwe_redo(&f.world) == ZWE_NO_REDO);
    f.entities[0].generation = UINT32_MAX;
    h = (zwe_handle)UINT32_MAX << 32;
    uint64_t maximum = zwe_world_digest(&f.world);
    (void)one(&f, edit(ZWE_DELETE, h));
    assert(f.entities[0].generation == 0 && !f.entities[0].live);
    assert(zwe_tx_begin(&f.world) == ZWE_OK);
    zwe_op op = create(ZWE_ROOT, 0);
    assert(zwe_tx_add(&f.world, &op, NULL) == ZWE_CAPACITY);
    assert(zwe_tx_abort(&f.world) == ZWE_OK);
    assert(zwe_undo(&f.world) == ZWE_OK);
    assert(zwe_world_digest(&f.world) == maximum);
    assert(zwe_redo(&f.world) == ZWE_OK);
    assert(f.entities[0].generation == 0);
}

static void test_deterministic_digest(void)
{
    fixture a, b;
    setup(&a); setup(&b);
    zwe_op op = create(ZWE_ROOT, -0.0);
    op.asset.hash[7] = 42; op.tags = UINT64_C(0xfedcba9876543210);
    zwe_handle ha = one(&a, op);
    zwe_handle hb = one(&b, op);
    assert(ha == hb);
    assert(zwe_world_digest(&a.world) == zwe_world_digest(&b.world));
    assert(!memcmp(a.entities, b.entities, sizeof a.entities));
    (void)one(&b, tags(hb, 1));
    assert(zwe_world_digest(&a.world) != zwe_world_digest(&b.world));
}

int main(void)
{
    test_atomic_failure();
    test_cycle_rejection();
    test_undo_redo();
    test_stale_handle();
    test_transform_guards();
    test_null_alias_capacity();
    test_journal_wrap_and_generation_limit();
    test_deterministic_digest();
    puts("zworldedit tests ok"); return 0;
}
