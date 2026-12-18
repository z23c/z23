/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 *
 * Bounded linear history: per-entity before/after images, undo, redo,
 * oldest-first eviction and rollback to a checkpoint epoch.
 */
#include "zedit_internal.h"

#include <string.h>

static bool same_entity(const zedit_entity *a, const zedit_entity *b)
{
    return a->generation == b->generation && a->parent_id == b->parent_id &&
           a->material_id == b->material_id && a->tag_mask == b->tag_mask &&
           memcmp(a->pos, b->pos, sizeof a->pos) == 0 &&
           memcmp(a->rot_quat, b->rot_quat, sizeof a->rot_quat) == 0 &&
           memcmp(a->scale, b->scale, sizeof a->scale) == 0 &&
           memcmp(a->asset_hash, b->asset_hash, sizeof a->asset_hash) == 0;
}

bool zedit_walk_next(zedit_walk *w, zedit_delta *out)
{
    while (w->i < w->old_count || w->j < w->new_count) {
        const zedit_entity *a =
            w->i < w->old_count ? &w->old_list[w->i] : NULL;
        const zedit_entity *b =
            w->j < w->new_count ? &w->new_list[w->j] : NULL;
        if (a && b && a->id != b->id) {
            if (a->id < b->id)
                b = NULL;
            else
                a = NULL;
        }
        w->i += a != NULL;
        w->j += b != NULL;
        if (a && b && same_entity(a, b))
            continue;
        memset(out, 0, sizeof *out);
        if (a) {
            out->before = *a;
            out->has_before = 1u;
        }
        if (b) {
            out->after = *b;
            out->has_after = 1u;
        }
        return true;
    }
    return false;
}

int zedit_history_init(zedit_history *history, const zedit_world *world,
                       zedit_delta *storage, uint32_t delta_cap)
{
    if (!history || !world || !world->entities || !storage ||
        !zedit_array_fits(delta_cap, sizeof *storage))
        return ZEDIT_ERR_ARGS;
    zedit_span spans[] = {
        {history, sizeof *history},
        {storage, (size_t)delta_cap * sizeof *storage},
        {world, sizeof *world},
        {world->entities, (size_t)world->cap * sizeof *world->entities}};
    if (zedit_spans_overlap(spans, 4u))
        return ZEDIT_ERR_ALIAS;
    *history = (zedit_history){.deltas = storage, .delta_cap = delta_cap,
                               .owner_world = world, .owner_cap = world->cap};
    zedit_history_sync(history, world);
    return ZEDIT_OK;
}

void zedit_history_sync(zedit_history *h, const zedit_world *world)
{
    h->world_revision = world->revision;
    h->world_digest = zedit_digest(world);
}

bool zedit_history_current(const zedit_history *h, const zedit_world *world)
{
    return h->owner_world == world && h->owner_cap == world->cap &&
           h->world_revision == world->revision &&
           h->world_digest == zedit_digest(world);
}

static void evict_oldest(zedit_history *h)
{
    uint32_t gone = h->entries[0].count;
    h->base_epoch = h->entries[0].epoch;
    memmove(h->deltas, h->deltas + gone,
            (size_t)(h->used - gone) * sizeof *h->deltas);
    memmove(h->entries, h->entries + 1,
            (size_t)(h->len - 1u) * sizeof *h->entries);
    h->used -= gone;
    --h->len;
    --h->cursor;
    for (uint32_t i = 0; i < h->len; ++i)
        h->entries[i].first -= gone;
}

void zedit_history_record(zedit_history *h, zedit_walk walk, uint32_t n)
{
    h->len = h->cursor;
    h->used = h->len ? h->entries[h->len - 1u].first +
                           h->entries[h->len - 1u].count
                     : 0u;
    while (h->len == ZEDIT_HISTORY_MAX || n > h->delta_cap - h->used)
        evict_oldest(h);
    h->entries[h->len] =
        (zedit_history_entry){h->used, n, ++h->last_epoch};
    for (uint32_t i = 0; i < n; ++i)
        (void)zedit_walk_next(&walk, &h->deltas[h->used++]);
    h->cursor = ++h->len;
}

static int check_step(const zedit_world *world, const zedit_history *h)
{
    if (!world || !world->entities || !h || !h->deltas)
        return ZEDIT_ERR_ARGS;
    zedit_span spans[] = {
        {h, sizeof *h},
        {h->deltas, (size_t)h->delta_cap * sizeof *h->deltas},
        {world, sizeof *world},
        {world->entities, (size_t)world->cap * sizeof *world->entities}};
    if (zedit_spans_overlap(spans, 4u))
        return ZEDIT_ERR_ALIAS;
    if (world->frame_open)
        return ZEDIT_ERR_BUSY;
    return zedit_history_current(h, world) ? ZEDIT_OK : ZEDIT_ERR_SYNC;
}

/* Removals run first so the world never exceeds its capacity. */
static void replay(zedit_world *world, zedit_history *h,
                   const zedit_history_entry *tx, bool forward)
{
    const zedit_delta *d = h->deltas + tx->first;
    for (uint32_t i = 0; i < tx->count; ++i) {
        const zedit_entity *from = forward ? &d[i].before : &d[i].after;
        if (forward ? d[i].has_before : d[i].has_after)
            zedit_remove(world->entities, &world->count, from->id);
    }
    for (uint32_t i = 0; i < tx->count; ++i) {
        const zedit_entity *to = forward ? &d[i].after : &d[i].before;
        if (forward ? d[i].has_after : d[i].has_before)
            zedit_insert(world->entities, &world->count, to);
    }
    ++world->revision;
    zedit_history_sync(h, world);
}

int zedit_undo(zedit_world *world, zedit_history *history)
{
    int rc = check_step(world, history);
    if (rc != ZEDIT_OK)
        return rc;
    if (!history->cursor)
        return ZEDIT_ERR_NOTHING;
    replay(world, history, &history->entries[--history->cursor], false);
    return ZEDIT_OK;
}

int zedit_redo(zedit_world *world, zedit_history *history)
{
    int rc = check_step(world, history);
    if (rc != ZEDIT_OK)
        return rc;
    if (history->cursor == history->len)
        return ZEDIT_ERR_NOTHING;
    replay(world, history, &history->entries[history->cursor++], true);
    return ZEDIT_OK;
}

static uint64_t epoch_at(const zedit_history *h, uint32_t applied)
{
    return applied ? h->entries[applied - 1u].epoch : h->base_epoch;
}

uint64_t zedit_checkpoint(const zedit_history *history)
{
    return history ? epoch_at(history, history->cursor) : 0u;
}

int zedit_rollback(zedit_world *world, zedit_history *history, uint64_t epoch)
{
    int rc = check_step(world, history);
    if (rc != ZEDIT_OK)
        return rc;
    uint32_t target = history->cursor;
    while (epoch_at(history, target) != epoch) {
        if (!target)
            return ZEDIT_ERR_EPOCH;
        --target;
    }
    while (history->cursor > target)
        replay(world, history, &history->entries[--history->cursor], false);
    return ZEDIT_OK;
}
