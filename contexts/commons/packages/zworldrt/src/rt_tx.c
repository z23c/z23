/* SPDX-License-Identifier: Apache-2.0 */
#include "zwrt_internal.h"

void zwrt_stage(zwrt_world *w)
{
    size_t n = 1 + (w->cap - 1) / ZWRT_WIDTH;
    zwrt_block *dst = w->scratch.blocks;
    memcpy(dst, w->live.blocks, n * sizeof(*dst));
    w->scratch = w->live;
    w->live.blocks = dst;
}

static uint32_t *generation(zwrt_state *s, uint32_t i)
{
    return &s->blocks[i / ZWRT_WIDTH].gen[i % ZWRT_WIDTH];
}

static bool spawn(zwrt_world *w, const zwrt_entity *e)
{
    zwrt_state *s = &w->live;
    if (s->count >= w->cap || w->issued == UINT32_MAX || !zwrt_valid_entity(e))
        return false;
    while (*generation(s, s->hint))
        s->hint = (s->hint + 1) % w->cap;
    *generation(s, s->hint) = ++w->issued;
    zwrt_store(s, s->hint, e);
    s->count++;
    s->hint = (s->hint + 1) % w->cap;
    return true;
}

static bool apply_one(zwrt_world *w, const zwrt_edit *op)
{
    if (op->action == ZWRT_SPAWN)
        return spawn(w, &op->value);
    zwrt_entity e;
    if (!zwrt_get(w, op->target, &e))
        return false;
    uint32_t i = op->target.idx;
    switch (op->action) {
    case ZWRT_DESTROY:
        *generation(&w->live, i) = 0;
        w->live.hint = i;
        w->live.count--;
        return true;
    case ZWRT_MOVE:
        memcpy(e.world_pos, op->value.world_pos, sizeof(e.world_pos));
        if (!zwrt_valid_entity(&e))
            return false;
        break;
    case ZWRT_SET_ASSET_REV:
        e.asset_rev = op->value.asset_rev;
        break;
    default:
        return false;
    }
    zwrt_store(&w->live, i, &e);
    return true;
}

bool zwrt_apply(zwrt_world *w, const zwrt_edit *ops, size_t n)
{
    for (size_t i = 0; i < n; i++)
        if (!apply_one(w, &ops[i]))
            return false;
    return true;
}

bool zwrt_undo_last_tx(zwrt_world *w)
{
    if (!w || w->busy || !w->undoable)
        return false;
    zwrt_state tmp = w->live;
    w->live = w->prior;
    w->prior = tmp;
    w->undoable = false;
    return true;
}
