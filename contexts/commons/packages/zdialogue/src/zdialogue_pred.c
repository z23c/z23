/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zdialogue_util.h"

static int flag_set_reason(const zdg_state *st, uint8_t slot)
{
    if (slot >= ZDG_FLAG_BITS)
        return ZDG_LOCK_FLAG_OFF;
    if ((st->flags & (UINT64_C(1) << slot)) != 0)
        return ZDG_OPEN;
    return ZDG_LOCK_FLAG_OFF;
}

static int flag_clear_reason(const zdg_state *st, uint8_t slot)
{
    if (slot >= ZDG_FLAG_BITS)
        return ZDG_LOCK_FLAG_ON;
    if ((st->flags & (UINT64_C(1) << slot)) != 0)
        return ZDG_LOCK_FLAG_ON;
    return ZDG_OPEN;
}

static int stat_open(int32_t value, int32_t threshold, int mode)
{
    if (mode == 0)
        return value >= threshold;
    if (mode == 1)
        return value <= threshold;
    return value == threshold;
}

static int stat_reason(const zdg_state *st, const zdg_cond *cond, int mode)
{
    if (cond->slot >= ZDG_VARS)
        return ZDG_LOCK_STAT;
    if (stat_open(st->var[cond->slot], cond->threshold, mode))
        return ZDG_OPEN;
    return ZDG_LOCK_STAT;
}

static int unseen_reason(const zdg_state *st, uint8_t slot)
{
    uint64_t bit = zdg_bit(slot);
    if (bit == 0)
        return ZDG_LOCK_SEEN;
    if ((st->visited & bit) != 0)
        return ZDG_LOCK_SEEN;
    return ZDG_OPEN;
}

static int one_reason(const zdg_state *st, const zdg_cond *cond)
{
    switch (cond->kind) {
    case ZDG_COND_ALWAYS:
        return ZDG_OPEN;
    case ZDG_COND_FLAG_SET:
        return flag_set_reason(st, cond->slot);
    case ZDG_COND_FLAG_CLEAR:
        return flag_clear_reason(st, cond->slot);
    case ZDG_COND_GE:
        return stat_reason(st, cond, 0);
    case ZDG_COND_LE:
        return stat_reason(st, cond, 1);
    case ZDG_COND_EQ:
        return stat_reason(st, cond, 2);
    case ZDG_COND_UNSEEN:
        return unseen_reason(st, cond->slot);
    default:
        return ZDG_LOCK_STAT;
    }
}

int zdg_choice_reason(const zdg_state *st, const zdg_choice *choice)
{
    if (choice->cond_count > ZDG_CONDS)
        return ZDG_LOCK_STAT;
    uint8_t i = 0;
    while (i < choice->cond_count) {
        int reason = one_reason(st, &choice->cond[i]);
        if (reason != ZDG_OPEN)
            return reason;
        i++;
    }
    return ZDG_OPEN;
}

static int effect_ok(const zdg_effect *effect)
{
    if (effect->kind == ZDG_EFF_NONE)
        return 1;
    if (effect->kind == ZDG_EFF_SET_FLAG || effect->kind == ZDG_EFF_CLEAR_FLAG)
        return effect->slot < ZDG_FLAG_BITS;
    if (effect->kind == ZDG_EFF_ADD || effect->kind == ZDG_EFF_SET)
        return effect->slot < ZDG_VARS;
    return 0;
}

static int effects_ok(const zdg_effect *effect, uint8_t count)
{
    uint8_t i = 0;
    while (i < count) {
        if (!effect_ok(&effect[i]))
            return 0;
        i++;
    }
    return 1;
}

static int cond_ok(const zdg_cond *cond)
{
    if (cond->kind == ZDG_COND_ALWAYS)
        return 1;
    if (cond->kind == ZDG_COND_FLAG_SET || cond->kind == ZDG_COND_FLAG_CLEAR)
        return cond->slot < ZDG_FLAG_BITS;
    if (cond->kind == ZDG_COND_GE || cond->kind == ZDG_COND_LE)
        return cond->slot < ZDG_VARS;
    if (cond->kind == ZDG_COND_EQ)
        return cond->slot < ZDG_VARS;
    if (cond->kind == ZDG_COND_UNSEEN)
        return cond->slot >= 1 && cond->slot <= ZDG_ID_MAX;
    return 0;
}

static int conds_ok(const zdg_cond *cond, uint8_t count)
{
    uint8_t i = 0;
    while (i < count) {
        if (!cond_ok(&cond[i]))
            return 0;
        i++;
    }
    return 1;
}

static int choice_ok(const zdg_choice *choice)
{
    if (choice->cond_count > ZDG_CONDS)
        return 0;
    if (choice->effect_count > ZDG_EFFECTS)
        return 0;
    if (!conds_ok(choice->cond, choice->cond_count))
        return 0;
    return effects_ok(choice->effect, choice->effect_count);
}

static int node_ok(const zdg_node *node)
{
    if (node->choice_count > ZDG_CHOICES)
        return 0;
    if (node->effect_count > ZDG_EFFECTS)
        return 0;
    if (!effects_ok(node->effect, node->effect_count))
        return 0;
    uint8_t i = 0;
    while (i < node->choice_count) {
        if (!choice_ok(&node->choice[i]))
            return 0;
        i++;
    }
    return 1;
}

int zdg_limits_ok(const zdg_graph *graph)
{
    uint16_t i = 0;
    while (i < graph->count) {
        if (!node_ok(&graph->nodes[i]))
            return 0;
        i++;
    }
    return 1;
}
