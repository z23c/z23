/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 *
 * Staging, validation, preview and atomic commit. A batch is first built
 * on a private copy of the world, so the live world is written only after
 * every op has passed.
 */
#include "zedit_internal.h"

#include <math.h>
#include <string.h>

/* The batch under construction. */
typedef struct {
    zedit_entity *list;
    uint32_t count, cap;
    uint32_t live_generation; /* newer generations were born in this batch */
    uint32_t last_generation;
} shadow;

int zedit_tx_init(zedit_tx *tx, zedit_op *ops, uint32_t op_cap,
                  zedit_entity *scratch, uint32_t scratch_cap)
{
    if (!tx || !ops || !scratch || !zedit_array_fits(op_cap, sizeof *ops) ||
        !zedit_array_fits(scratch_cap, sizeof *scratch))
        return ZEDIT_ERR_ARGS;
    zedit_span spans[] = {{tx, sizeof *tx},
                          {ops, (size_t)op_cap * sizeof *ops},
                          {scratch, (size_t)scratch_cap * sizeof *scratch}};
    if (zedit_spans_overlap(spans, 3u))
        return ZEDIT_ERR_ALIAS;
    *tx = (zedit_tx){.ops = ops, .scratch = scratch, .op_cap = op_cap,
                     .scratch_cap = scratch_cap};
    return ZEDIT_OK;
}

int zedit_tx_stage(zedit_tx *tx, const zedit_op *op)
{
    if (!tx || !tx->ops)
        return ZEDIT_ERR_ARGS;
    if (tx->fault)
        return (int)tx->fault;
    int rc = ZEDIT_OK;
    if (!op || op->kind < ZEDIT_OP_CREATE || op->kind > ZEDIT_OP_SET_MATERIAL) {
        rc = ZEDIT_ERR_ARGS;
    } else {
        zedit_span spans[] = {
            {op, sizeof *op},
            {tx, sizeof *tx},
            {tx->ops, (size_t)tx->op_cap * sizeof *tx->ops},
            {tx->scratch, (size_t)tx->scratch_cap * sizeof *tx->scratch}};
        if (zedit_spans_overlap(spans, 4u))
            rc = ZEDIT_ERR_ALIAS;
        else if (tx->op_count == tx->op_cap)
            rc = ZEDIT_ERR_FULL;
    }
    if (rc != ZEDIT_OK) {
        /* A batch with a missing op must never commit in part. */
        tx->fault = (uint32_t)rc;
        tx->bad_op = tx->op_count;
        return rc;
    }
    tx->ops[tx->op_count++] = *op;
    return ZEDIT_OK;
}

static bool transform_ok(const zedit_entity *e)
{
    double norm_sq = 0.0;
    for (unsigned a = 0; a < 4u; ++a) {
        if (!isfinite(e->rot_quat[a]))
            return false;
        norm_sq += e->rot_quat[a] * e->rot_quat[a];
    }
    for (unsigned a = 0; a < 3u; ++a) {
        if (!isfinite(e->pos[a]) || !isfinite(e->scale[a]) ||
            !(e->scale[a] > 0.0))
            return false;
    }
    return fabs(norm_sq - 1.0) <= ZEDIT_QUAT_TOLERANCE;
}

/* Walk up from parent; meeting child means the edge would close a loop. */
static int parent_ok(const shadow *s, uint32_t child, uint32_t parent)
{
    for (uint32_t steps = 0; parent; ++steps) {
        if (parent == child || steps > s->count)
            return ZEDIT_ERR_CYCLE;
        const zedit_entity *p = zedit_find(s->list, s->count, parent);
        if (!p)
            return ZEDIT_ERR_PARENT;
        parent = p->parent_id;
    }
    return ZEDIT_OK;
}

static int apply_create(shadow *s, const zedit_entity *want)
{
    if (!want->id || zedit_find(s->list, s->count, want->id))
        return ZEDIT_ERR_ID;
    if (s->count == s->cap || s->last_generation == UINT32_MAX)
        return ZEDIT_ERR_CAPACITY;
    if (!transform_ok(want))
        return ZEDIT_ERR_TRANSFORM;
    int rc = parent_ok(s, want->id, want->parent_id);
    if (rc != ZEDIT_OK)
        return rc;
    zedit_entity made = *want;
    made.generation = ++s->last_generation;
    zedit_insert(s->list, &s->count, &made);
    return ZEDIT_OK;
}

static int apply_delete(shadow *s, uint32_t id)
{
    for (uint32_t i = 0; i < s->count; ++i) {
        if (s->list[i].parent_id == id)
            return ZEDIT_ERR_CHILDREN;
    }
    zedit_remove(s->list, &s->count, id);
    return ZEDIT_OK;
}

static int apply_change(shadow *s, zedit_entity *e, const zedit_op *op)
{
    const zedit_entity *want = &op->entity;
    if (op->kind == ZEDIT_OP_SET_TRANSFORM) {
        if (!transform_ok(want))
            return ZEDIT_ERR_TRANSFORM;
        memcpy(e->pos, want->pos, sizeof e->pos);
        memcpy(e->rot_quat, want->rot_quat, sizeof e->rot_quat);
        memcpy(e->scale, want->scale, sizeof e->scale);
    } else if (op->kind == ZEDIT_OP_SET_PARENT) {
        int rc = parent_ok(s, e->id, want->parent_id);
        if (rc != ZEDIT_OK)
            return rc;
        e->parent_id = want->parent_id;
    } else if (op->kind == ZEDIT_OP_SWAP_ASSET) {
        memcpy(e->asset_hash, want->asset_hash, sizeof e->asset_hash);
    } else {
        e->material_id = want->material_id;
    }
    return ZEDIT_OK;
}

static int apply_op(shadow *s, const zedit_op *op)
{
    if (op->kind == ZEDIT_OP_CREATE)
        return apply_create(s, &op->entity);
    zedit_entity *e = zedit_find(s->list, s->count, op->entity.id);
    if (!e)
        return ZEDIT_ERR_STALE;
    uint32_t gen = op->entity.generation;
    if (gen ? gen != e->generation : e->generation <= s->live_generation)
        return ZEDIT_ERR_STALE;
    if (op->kind == ZEDIT_OP_DELETE)
        return apply_delete(s, e->id);
    return apply_change(s, e, op);
}

static int check_buffers(const zedit_world *world, const zedit_tx *tx,
                         const zedit_diff_summary *out)
{
    if (!world || !world->entities || !tx || !tx->ops || !out)
        return ZEDIT_ERR_ARGS;
    if (tx->scratch_cap < world->cap)
        return ZEDIT_ERR_ARGS;
    zedit_span spans[] = {
        {world, sizeof *world},
        {world->entities, (size_t)world->cap * sizeof *world->entities},
        {tx, sizeof *tx},
        {tx->ops, (size_t)tx->op_cap * sizeof *tx->ops},
        {tx->scratch, (size_t)tx->scratch_cap * sizeof *tx->scratch},
        {out, sizeof *out}};
    return zedit_spans_overlap(spans, 6u) ? ZEDIT_ERR_ALIAS : ZEDIT_OK;
}

static int build_shadow(const zedit_world *world, zedit_tx *tx, shadow *s)
{
    if (tx->fault)
        return (int)tx->fault;
    *s = (shadow){tx->scratch, world->count, world->cap,
                  world->last_generation, world->last_generation};
    memcpy(s->list, world->entities, (size_t)s->count * sizeof *s->list);
    for (uint32_t i = 0; i < tx->op_count; ++i) {
        int rc = apply_op(s, &tx->ops[i]);
        if (rc != ZEDIT_OK) {
            tx->bad_op = i;
            return rc;
        }
    }
    return ZEDIT_OK;
}

static void tally(zedit_diff_summary *sum, const zedit_delta *d)
{
    const zedit_entity *a = &d->before, *b = &d->after;
    if (!d->has_before || !d->has_after ||
        a->generation != b->generation) {
        sum->created += d->has_after;
        sum->deleted += d->has_before;
        return;
    }
    sum->moved += memcmp(a->pos, b->pos, sizeof a->pos) != 0 ||
                  memcmp(a->rot_quat, b->rot_quat, sizeof a->rot_quat) != 0 ||
                  memcmp(a->scale, b->scale, sizeof a->scale) != 0;
    sum->reparented += a->parent_id != b->parent_id;
    sum->assets_swapped +=
        memcmp(a->asset_hash, b->asset_hash, sizeof a->asset_hash) != 0;
    sum->materials_changed += a->material_id != b->material_id;
}

static uint32_t summarize(zedit_walk walk, zedit_diff_summary *sum)
{
    zedit_delta d;
    uint32_t n = 0u;
    *sum = (zedit_diff_summary){0};
    for (; zedit_walk_next(&walk, &d); ++n)
        tally(sum, &d);
    return n;
}

int zedit_tx_preview(const zedit_world *world, zedit_tx *tx,
                     zedit_diff_summary *out)
{
    int rc = check_buffers(world, tx, out);
    if (rc != ZEDIT_OK)
        return rc;
    shadow s;
    rc = build_shadow(world, tx, &s);
    if (rc != ZEDIT_OK)
        return rc;
    zedit_walk walk = {world->entities, s.list, world->count, s.count, 0, 0};
    (void)summarize(walk, out);
    return ZEDIT_OK;
}

static int check_history(const zedit_world *world, const zedit_history *h,
                         const zedit_tx *tx, const zedit_diff_summary *out)
{
    if (!h || !h->deltas)
        return ZEDIT_ERR_ARGS;
    zedit_span spans[] = {
        {h, sizeof *h},
        {h->deltas, (size_t)h->delta_cap * sizeof *h->deltas},
        {world, sizeof *world},
        {world->entities, (size_t)world->cap * sizeof *world->entities},
        {tx, sizeof *tx},
        {tx->ops, (size_t)tx->op_cap * sizeof *tx->ops},
        {tx->scratch, (size_t)tx->scratch_cap * sizeof *tx->scratch},
        {out, sizeof *out}};
    if (zedit_spans_overlap(spans, 8u))
        return ZEDIT_ERR_ALIAS;
    if (world->frame_open)
        return ZEDIT_ERR_BUSY;
    return zedit_history_current(h, world) ? ZEDIT_OK : ZEDIT_ERR_SYNC;
}

int zedit_tx_commit(zedit_world *world, zedit_history *history, zedit_tx *tx,
                    zedit_diff_summary *out)
{
    int rc = check_buffers(world, tx, out);
    if (rc == ZEDIT_OK)
        rc = check_history(world, history, tx, out);
    shadow s;
    if (rc == ZEDIT_OK)
        rc = build_shadow(world, tx, &s);
    if (rc != ZEDIT_OK)
        return rc;
    zedit_walk walk = {world->entities, s.list, world->count, s.count, 0, 0};
    zedit_diff_summary sum;
    uint32_t n = summarize(walk, &sum);
    if (!n)
        return ZEDIT_ERR_EMPTY;
    if (n > history->delta_cap)
        return ZEDIT_ERR_HISTORY;
    /* Nothing below can fail. Record before the live images change. */
    zedit_history_record(history, walk, n);
    memcpy(world->entities, s.list, (size_t)s.count * sizeof *s.list);
    world->count = s.count;
    world->last_generation = s.last_generation;
    ++world->revision;
    zedit_history_sync(history, world);
    tx->op_count = 0u;
    *out = sum;
    return ZEDIT_OK;
}
