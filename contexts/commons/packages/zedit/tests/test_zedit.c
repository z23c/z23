/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 *
 * Qualification suite: inspection, atomic rejection, exact undo/redo,
 * bounded history and fail-closed inputs. Exits nonzero on any failure
 * and prints a digest of the final states for determinism comparison.
 */
#include "zedit/zedit.h"

#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

enum { CAP = 32, OPS = 16, DELTAS = 256 };

typedef struct {
    zedit_world w;
    zedit_history h;
    zedit_tx tx;
    zedit_diff_summary diff;
    zedit_entity live[CAP], scratch[CAP];
    zedit_op ops[OPS];
    zedit_delta deltas[DELTAS];
} rig;

static rig R;
static int fails;
static uint64_t dig = UINT64_C(0xcbf29ce484222325);

static void check(int ok, int line)
{
    if (!ok) {
        ++fails;
        fprintf(stderr, "test_zedit: failed at line %d\n", line);
    }
}

static void is(int got, int want, int line)
{
    check(got == want, line);
    if (got != want)
        fprintf(stderr, "  got %d want %d\n", got, want);
}

static zedit_op mk(uint32_t kind, uint32_t id, uint32_t parent)
{
    zedit_op op = {kind, {.id = id, .parent_id = parent,
                          .tag_mask = id & 3u, .rot_quat = {0, 0, 0, 1},
                          .scale = {1, 1, 1}}};
    op.entity.pos[0] = (double)id;
    op.entity.asset_hash[0] = (uint8_t)id;
    return op;
}

/* An edit aimed at a live entity, starting from its current fields. */
static zedit_op on(uint32_t kind, uint32_t id)
{
    zedit_op op = {kind, {0}};
    is(zedit_get(&R.w, id, &op.entity), ZEDIT_OK, __LINE__);
    return op;
}

static void stage(zedit_op op)
{
    is(zedit_tx_stage(&R.tx, &op), ZEDIT_OK, __LINE__);
}

static int commit(void)
{
    return zedit_tx_commit(&R.w, &R.h, &R.tx, &R.diff);
}

static void reset_tx(void)
{
    is(zedit_tx_init(&R.tx, R.ops, OPS, R.scratch, CAP), ZEDIT_OK, __LINE__);
}

/* Scene: 1 is the root of 2 and 3; 4 is a child of 2; 5 is a second root. */
static void setup(void)
{
    memset(&R, 0, sizeof R);
    is(zedit_world_init(&R.w, R.live, CAP), ZEDIT_OK, __LINE__);
    is(zedit_history_init(&R.h, &R.w, R.deltas, DELTAS), ZEDIT_OK, __LINE__);
    reset_tx();
    static const uint32_t parent[5] = {0, 1, 1, 2, 0};
    for (uint32_t i = 0; i < 5u; ++i)
        stage(mk(ZEDIT_OP_CREATE, i + 1u, parent[i]));
    is(commit(), ZEDIT_OK, __LINE__);
    check(R.diff.created == 5u && R.w.count == 5u, __LINE__);
}

static void expect_ids(const zedit_hits *hits, const char *want, int line)
{
    char got[CAP * 4] = "";
    size_t n = 0;
    for (uint32_t i = 0; i < hits->count; ++i)
        n += (size_t)snprintf(got + n, sizeof got - n, "%u ",
                              (unsigned)hits->rows[i].id);
    check(strcmp(got, want) == 0, line);
}

static void test_queries(void)
{
    setup();
    zedit_hit rows[8];
    zedit_hits hits = {rows, 8u, 0, 0};
    is(zedit_query_by_tag(&R.w, 1u, &hits), ZEDIT_OK, __LINE__);
    expect_ids(&hits, "1 3 5 ", __LINE__);
    is(zedit_query_by_tag(&R.w, 3u, &hits), ZEDIT_OK, __LINE__);
    expect_ids(&hits, "3 ", __LINE__);
    double c[3] = {3, 0, 0};
    is(zedit_query_in_radius(&R.w, c, 1.0, &hits), ZEDIT_OK, __LINE__);
    expect_ids(&hits, "2 3 4 ", __LINE__);
    is(zedit_query_children(&R.w, 1u, &hits), ZEDIT_OK, __LINE__);
    expect_ids(&hits, "2 3 ", __LINE__);
    is(zedit_query_children(&R.w, 0u, &hits), ZEDIT_OK, __LINE__);
    expect_ids(&hits, "1 5 ", __LINE__);
    hits.cap = 1u;
    is(zedit_query_by_tag(&R.w, 0u, &hits), ZEDIT_OK, __LINE__);
    check(hits.count == 1u && hits.total == 5u, __LINE__);
    is(zedit_query_in_radius(&R.w, c, -1.0, &hits), ZEDIT_ERR_ARGS, __LINE__);
    c[1] = NAN;
    is(zedit_query_in_radius(&R.w, c, 1.0, &hits), ZEDIT_ERR_ARGS, __LINE__);
}

/* Four good ops, then a fifth that must sink the whole batch. */
static void sink(zedit_op fifth, int want, int line)
{
    static zedit_entity live[CAP];
    static zedit_history hist;
    reset_tx();
    stage(mk(ZEDIT_OP_CREATE, 9u, 1u));
    stage(on(ZEDIT_OP_DELETE, 3u));
    zedit_op move = on(ZEDIT_OP_SET_TRANSFORM, 5u);
    move.entity.pos[2] = 7.0;
    stage(move);
    zedit_op mat = on(ZEDIT_OP_SET_MATERIAL, 4u);
    mat.entity.material_id = 12u;
    stage(mat);
    stage(fifth);
    uint64_t before = zedit_digest(&R.w);
    zedit_world w = R.w;
    memcpy(live, R.live, sizeof live);
    hist = R.h;
    is(zedit_tx_preview(&R.w, &R.tx, &R.diff), want, line);
    is(commit(), want, line);
    check(R.tx.bad_op == 4u && zedit_digest(&R.w) == before, line);
    check(memcmp(&w, &R.w, sizeof w) == 0 &&
          memcmp(live, R.live, sizeof live) == 0 &&
          memcmp(&hist, &R.h, sizeof hist) == 0, line);
}

static void test_atomic_rejection(void)
{
    setup();
    zedit_op op = on(ZEDIT_OP_SET_PARENT, 1u);
    op.entity.parent_id = 4u; /* 1 -> 4 -> 2 -> 1 */
    sink(op, ZEDIT_ERR_CYCLE, __LINE__);
    op.entity.parent_id = 9u; /* cycle through the batch's own child of 1 */
    sink(op, ZEDIT_ERR_CYCLE, __LINE__);
    op.entity.parent_id = 3u; /* deleted earlier in the batch */
    sink(op, ZEDIT_ERR_PARENT, __LINE__);
    op = on(ZEDIT_OP_SET_TRANSFORM, 2u);
    op.entity.pos[1] = NAN;
    sink(op, ZEDIT_ERR_TRANSFORM, __LINE__);
    op.entity.pos[1] = INFINITY;
    sink(op, ZEDIT_ERR_TRANSFORM, __LINE__);
    op = on(ZEDIT_OP_SET_TRANSFORM, 2u);
    op.entity.rot_quat[3] = 0.0;
    sink(op, ZEDIT_ERR_TRANSFORM, __LINE__);
    op.entity.rot_quat[3] = 2.0;
    sink(op, ZEDIT_ERR_TRANSFORM, __LINE__);
    op = on(ZEDIT_OP_SET_TRANSFORM, 2u);
    op.entity.scale[0] = 0.0;
    sink(op, ZEDIT_ERR_TRANSFORM, __LINE__);
    op.entity.scale[0] = -1.0;
    sink(op, ZEDIT_ERR_TRANSFORM, __LINE__);
    sink(on(ZEDIT_OP_DELETE, 2u), ZEDIT_ERR_CHILDREN, __LINE__);
    sink(mk(ZEDIT_OP_CREATE, 9u, 0u), ZEDIT_ERR_ID, __LINE__);
    sink(mk(ZEDIT_OP_CREATE, 0u, 0u), ZEDIT_ERR_ID, __LINE__);
    sink(mk(ZEDIT_OP_CREATE, 10u, 10u), ZEDIT_ERR_CYCLE, __LINE__);
    op = on(ZEDIT_OP_SWAP_ASSET, 2u);
    op.entity.generation += 100u;
    sink(op, ZEDIT_ERR_STALE, __LINE__);
    op.entity.generation = 0u; /* 0 only names entities born in the batch */
    sink(op, ZEDIT_ERR_STALE, __LINE__);
}

static void compound(uint32_t round)
{
    reset_tx();
    stage(mk(ZEDIT_OP_CREATE, 10u + round, 1u));
    zedit_op born = mk(ZEDIT_OP_SET_PARENT, 10u + round, 5u);
    stage(born);
    zedit_op move = on(ZEDIT_OP_SET_TRANSFORM, 1u);
    move.entity.pos[1] = (double)round + 0.5;
    stage(move);
    zedit_op swap = on(ZEDIT_OP_SWAP_ASSET, 2u);
    swap.entity.asset_hash[31] = (uint8_t)(round + 1u);
    stage(swap);
    if (round)
        stage(on(ZEDIT_OP_DELETE, 9u + round));
    is(commit(), ZEDIT_OK, __LINE__);
}

static void test_undo_redo(void)
{
    setup();
    uint64_t mark[11] = {zedit_digest(&R.w)};
    for (uint32_t i = 0; i < 10u; ++i) {
        compound(i);
        mark[i + 1u] = zedit_digest(&R.w);
        check(mark[i + 1u] != mark[i] && R.diff.created == 1u &&
              R.diff.moved == 1u && R.diff.assets_swapped == 1u &&
              R.diff.deleted == (i ? 1u : 0u), __LINE__);
    }
    for (uint32_t i = 10u; i-- > 0u;) {
        is(zedit_undo(&R.w, &R.h), ZEDIT_OK, __LINE__);
        check(zedit_digest(&R.w) == mark[i], __LINE__);
    }
    for (uint32_t i = 1u; i <= 10u; ++i) {
        is(zedit_redo(&R.w, &R.h), ZEDIT_OK, __LINE__);
        check(zedit_digest(&R.w) == mark[i], __LINE__);
    }
    is(zedit_redo(&R.w, &R.h), ZEDIT_ERR_NOTHING, __LINE__);
    uint64_t tip = zedit_checkpoint(&R.h);
    for (int i = 0; i < 4; ++i)
        is(zedit_undo(&R.w, &R.h), ZEDIT_OK, __LINE__);
    uint64_t fork = zedit_checkpoint(&R.h);
    zedit_op mat = on(ZEDIT_OP_SET_MATERIAL, 5u);
    mat.entity.material_id = 77u;
    reset_tx();
    stage(mat);
    is(commit(), ZEDIT_OK, __LINE__);
    check(R.diff.materials_changed == 1u && R.h.len == R.h.cursor, __LINE__);
    is(zedit_redo(&R.w, &R.h), ZEDIT_ERR_NOTHING, __LINE__);
    is(zedit_rollback(&R.w, &R.h, tip), ZEDIT_ERR_EPOCH, __LINE__);
    is(zedit_rollback(&R.w, &R.h, fork), ZEDIT_OK, __LINE__);
    check(zedit_digest(&R.w) == mark[6], __LINE__);
    dig ^= mark[10];
}

static void nudge(double x)
{
    zedit_op move = on(ZEDIT_OP_SET_TRANSFORM, 1u);
    move.entity.pos[0] = x;
    reset_tx();
    stage(move);
    is(commit(), ZEDIT_OK, __LINE__);
}

static void test_bounds(void)
{
    setup();
    uint64_t start = zedit_checkpoint(&R.h), oldest = 0u, edge = 0u;
    for (int i = 0; i < 80; ++i) {
        nudge(100.0 + i);
        if (i == 15) {
            oldest = zedit_digest(&R.w);
            edge = zedit_checkpoint(&R.h);
        }
    }
    check(R.h.len == ZEDIT_HISTORY_MAX, __LINE__);
    is(zedit_rollback(&R.w, &R.h, start), ZEDIT_ERR_EPOCH, __LINE__);
    is(zedit_rollback(&R.w, &R.h, edge), ZEDIT_OK, __LINE__);
    is(zedit_undo(&R.w, &R.h), ZEDIT_ERR_NOTHING, __LINE__);
    check(zedit_digest(&R.w) == oldest, __LINE__);
    dig ^= oldest;

    setup(); /* delta storage, not slots, forces eviction here */
    is(zedit_history_init(&R.h, &R.w, R.deltas, 2u), ZEDIT_OK, __LINE__);
    for (int i = 0; i < 5; ++i)
        nudge(200.0 + i);
    check(R.h.len == 2u, __LINE__);
    reset_tx();
    for (uint32_t i = 20u; i < 23u; ++i)
        stage(mk(ZEDIT_OP_CREATE, i, 0u));
    is(commit(), ZEDIT_ERR_HISTORY, __LINE__);
    check(R.w.count == 5u && R.h.len == 2u, __LINE__);
}

static void test_fail_closed(void)
{
    setup();
    zedit_op op = mk(ZEDIT_OP_CREATE, 8u, 0u);
    reset_tx();
    stage(op);
    stage(on(ZEDIT_OP_DELETE, 3u));
    R.ops[1].kind = ZEDIT_OP_DELETE;
    is(zedit_frame_begin(&R.w), ZEDIT_OK, __LINE__);
    is(commit(), ZEDIT_ERR_BUSY, __LINE__);
    is(zedit_undo(&R.w, &R.h), ZEDIT_ERR_BUSY, __LINE__);
    is(zedit_frame_end(&R.w), ZEDIT_OK, __LINE__);

    reset_tx(); /* no net effect keeps the redo branch */
    stage(op);
    zedit_op gone = mk(ZEDIT_OP_DELETE, 8u, 0u);
    stage(gone);
    is(commit(), ZEDIT_ERR_EMPTY, __LINE__);

    is(zedit_tx_init(&R.tx, R.ops, 1u, R.scratch, CAP), ZEDIT_OK, __LINE__);
    stage(op);
    is(zedit_tx_stage(&R.tx, &gone), ZEDIT_ERR_FULL, __LINE__);
    is(commit(), ZEDIT_ERR_FULL, __LINE__);
    check(R.w.count == 5u, __LINE__);

    is(zedit_world_init(&R.w, R.live, 0u), ZEDIT_ERR_ARGS, __LINE__);
    is(zedit_tx_init(&R.tx, R.ops, 0u, R.scratch, CAP), ZEDIT_ERR_ARGS,
       __LINE__);
    is(zedit_history_init(&R.h, &R.w, R.deltas, 0u), ZEDIT_ERR_ARGS, __LINE__);
    is(zedit_tx_init(&R.tx, R.ops, OPS, R.live, CAP), ZEDIT_OK, __LINE__);
    is(commit(), ZEDIT_ERR_ALIAS, __LINE__); /* scratch is the live world */
    is(zedit_tx_init(&R.tx, R.ops, OPS, (zedit_entity *)(void *)R.ops, 2u),
       ZEDIT_ERR_ALIAS, __LINE__);
    reset_tx();
    is(zedit_tx_stage(&R.tx, &R.ops[0]), ZEDIT_ERR_ALIAS, __LINE__);
    is(zedit_get(&R.w, 1u, &R.live[1]), ZEDIT_ERR_ALIAS, __LINE__);
    zedit_hits hits = {(zedit_hit *)(void *)R.live, 4u, 0, 0};
    is(zedit_query_by_tag(&R.w, 0u, &hits), ZEDIT_ERR_ALIAS, __LINE__);
    is(zedit_history_init(&R.h, &R.w, (zedit_delta *)(void *)R.live, 2u),
       ZEDIT_ERR_ALIAS, __LINE__);

    setup(); /* a second history cannot undo past another's edits */
    static zedit_history other;
    static zedit_delta spare[8];
    is(zedit_history_init(&other, &R.w, spare, 8u), ZEDIT_OK, __LINE__);
    nudge(50.0);
    is(zedit_undo(&R.w, &other), ZEDIT_ERR_SYNC, __LINE__);

    reset_tx(); /* reused id gets a new generation; old handle is stale */
    zedit_op old = on(ZEDIT_OP_DELETE, 5u);
    stage(old);
    stage(mk(ZEDIT_OP_CREATE, 5u, 0u));
    is(commit(), ZEDIT_OK, __LINE__);
    check(R.diff.created == 1u && R.diff.deleted == 1u, __LINE__);
    reset_tx();
    stage(old);
    is(commit(), ZEDIT_ERR_STALE, __LINE__);

    reset_tx(); /* generation exhaustion, then world capacity */
    uint32_t last = R.w.last_generation;
    R.w.last_generation = UINT32_MAX;
    stage(mk(ZEDIT_OP_CREATE, 30u, 0u));
    is(commit(), ZEDIT_ERR_CAPACITY, __LINE__);
    R.w.last_generation = last;
    reset_tx();
    for (uint32_t id = 100u; R.w.count < CAP; ++id) {
        stage(mk(ZEDIT_OP_CREATE, id, 0u));
        is(commit(), ZEDIT_OK, __LINE__);
    }
    stage(mk(ZEDIT_OP_CREATE, 30u, 0u));
    is(commit(), ZEDIT_ERR_CAPACITY, __LINE__);
}

/* One radius query: the matching ids and their total. */
static void near(double x, double y, double radius, const char *want, int line)
{
    zedit_hit rows[8];
    zedit_hits hits = {rows, 8u, 0, 0};
    double c[3] = {x, y, 0};
    is(zedit_query_in_radius(&R.w, c, radius, &hits), ZEDIT_OK, line);
    expect_ids(&hits, want, line);
    check(hits.total == hits.count, line);
}

static void test_radius_extremes(void)
{
    setup();
    /* Squaring these would overflow to Inf <= Inf. */
    near(2e200, 0.0, 1e200, "", __LINE__);
    near(2e200, 0.0, 3e200, "1 2 3 4 5 ", __LINE__);
    /* Squaring this offset would underflow to 0 <= 0. */
    near(1.0, 1e-200, 0.0, "", __LINE__);
    near(1.0, 0.0, 0.0, "1 ", __LINE__);
    near(1.0, 1e-200, 1e-200, "1 ", __LINE__);
    near(1.0, 2e-200, 1e-200, "", __LINE__);
}

/* Every history entry point refuses this world and changes nothing. */
static void refused(zedit_world *world, uint64_t epoch, int line)
{
    static zedit_entity live[CAP];
    static zedit_history hist;
    zedit_world w = *world;
    memcpy(live, world->entities, sizeof live);
    hist = R.h;
    reset_tx();
    stage(mk(ZEDIT_OP_CREATE, 40u, 0u));
    is(zedit_tx_commit(world, &R.h, &R.tx, &R.diff), ZEDIT_ERR_SYNC, line);
    is(zedit_undo(world, &R.h), ZEDIT_ERR_SYNC, line);
    is(zedit_redo(world, &R.h), ZEDIT_ERR_SYNC, line);
    is(zedit_rollback(world, &R.h, epoch), ZEDIT_ERR_SYNC, line);
    check(memcmp(&w, world, sizeof w) == 0 &&
          memcmp(live, world->entities, sizeof live) == 0 &&
          memcmp(&hist, &R.h, sizeof hist) == 0, line);
}

static void test_foreign_world(void)
{
    static zedit_entity twin_live[CAP];
    static zedit_world twin;
    setup();
    uint64_t first = zedit_checkpoint(&R.h);
    nudge(60.0);
    nudge(61.0);
    is(zedit_undo(&R.w, &R.h), ZEDIT_OK, __LINE__); /* leaves a redo */

    /* Same revision, capacity and contents: only the world differs. */
    memcpy(twin_live, R.live, sizeof twin_live);
    twin = R.w;
    twin.entities = twin_live;
    refused(&twin, first, __LINE__);

    R.w.cap = CAP - 1u; /* the bound world, resized behind the history */
    refused(&R.w, first, __LINE__);
    R.w.cap = CAP;
    R.live[0].material_id ^= 1u; /* and edited behind it */
    refused(&R.w, first, __LINE__);
    R.live[0].material_id ^= 1u;
    is(zedit_rollback(&R.w, &R.h, first), ZEDIT_OK, __LINE__);

    /* An unrelated world that reached the same revision on its own. */
    static zedit_history other;
    static zedit_delta spare[8];
    setup();
    is(zedit_world_init(&twin, twin_live, CAP), ZEDIT_OK, __LINE__);
    is(zedit_history_init(&other, &twin, spare, 8u), ZEDIT_OK, __LINE__);
    reset_tx();
    stage(mk(ZEDIT_OP_CREATE, 1u, 0u));
    is(zedit_tx_commit(&twin, &other, &R.tx, &R.diff), ZEDIT_OK, __LINE__);
    check(twin.revision == R.w.revision, __LINE__);
    refused(&twin, zedit_checkpoint(&R.h), __LINE__);
}

int main(void)
{
    test_queries();
    test_atomic_rejection();
    test_undo_redo();
    test_bounds();
    test_fail_closed();
    test_radius_extremes();
    test_foreign_world();
    dig ^= zedit_digest(&R.w);
    printf("test_zedit: fails=%d digest=%016" PRIx64 "\n", fails, dig);
    return fails ? 1 : 0;
}
