/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zdialogue_util.h"

#include <limits.h>

static int32_t sat_add(int32_t a, int32_t b)
{
    int64_t sum = (int64_t)a + (int64_t)b;
    if (sum > INT32_MAX)
        return INT32_MAX;
    if (sum < INT32_MIN)
        return INT32_MIN;
    return (int32_t)sum;
}

static int set_flag(zdg_state *st, uint8_t slot)
{
    if (slot >= ZDG_FLAG_BITS)
        return ZDG_ERR_RANGE;
    st->flags |= UINT64_C(1) << slot;
    return ZDG_OK;
}

static int clear_flag(zdg_state *st, uint8_t slot)
{
    if (slot >= ZDG_FLAG_BITS)
        return ZDG_ERR_RANGE;
    st->flags &= ~(UINT64_C(1) << slot);
    return ZDG_OK;
}

static int add_var(zdg_state *st, uint8_t slot, int32_t amount)
{
    if (slot >= ZDG_VARS)
        return ZDG_ERR_RANGE;
    st->var[slot] = sat_add(st->var[slot], amount);
    return ZDG_OK;
}

static int set_var(zdg_state *st, uint8_t slot, int32_t amount)
{
    if (slot >= ZDG_VARS)
        return ZDG_ERR_RANGE;
    st->var[slot] = amount;
    return ZDG_OK;
}

static int apply_one(zdg_state *st, const zdg_effect *effect)
{
    switch (effect->kind) {
    case ZDG_EFF_NONE:
        return ZDG_OK;
    case ZDG_EFF_SET_FLAG:
        return set_flag(st, effect->slot);
    case ZDG_EFF_CLEAR_FLAG:
        return clear_flag(st, effect->slot);
    case ZDG_EFF_ADD:
        return add_var(st, effect->slot, effect->amount);
    case ZDG_EFF_SET:
        return set_var(st, effect->slot, effect->amount);
    default:
        return ZDG_ERR_RANGE;
    }
}

int zdg_apply_list(zdg_state *st, const zdg_effect *effect, uint8_t count)
{
    if (count > ZDG_EFFECTS)
        return ZDG_ERR_RANGE;
    if (count != 0 && !effect)
        return ZDG_ERR_NULL;
    uint8_t i = 0;
    while (i < count) {
        int rc = apply_one(st, &effect[i]);
        if (rc != ZDG_OK)
            return rc;
        i++;
    }
    return ZDG_OK;
}

static int enter_node(zdg_state *st, const zdg_graph *graph, uint16_t target)
{
    if (st->steps == UINT32_MAX)
        return ZDG_ERR_FULL;
    st->steps++;
    if (target == 0) {
        st->ended = 1;
        st->node_id = 0;
        return ZDG_OK;
    }
    const zdg_node *node = zdg_find(graph, target);
    if (!node)
        return ZDG_ERR_RANGE;
    st->node_id = target;
    st->visited |= zdg_bit(target);
    return zdg_apply_list(st, node->effect, node->effect_count);
}

static int choose_node(const zdg_graph *graph, const zdg_state *st,
                       const zdg_node **out)
{
    if (st->ended)
        return ZDG_ERR_STATE;
    const zdg_node *node = zdg_find(graph, st->node_id);
    if (!node || node->choice_count == 0)
        return ZDG_ERR_STATE;
    if (node->choice_count > ZDG_CHOICES)
        return ZDG_ERR_RANGE;
    *out = node;
    return ZDG_OK;
}

int zdg_choose(const zdg_graph *graph, zdg_state *st, uint8_t index)
{
    if (!graph || !st)
        return ZDG_ERR_NULL;
    int rc = zdg_graph_span(graph);
    if (rc != ZDG_OK)
        return rc;
    if (zdg_state_alias(st, graph))
        return ZDG_ERR_ALIAS;
    const zdg_node *node = NULL;
    rc = choose_node(graph, st, &node);
    if (rc != ZDG_OK)
        return rc;
    if (index >= node->choice_count)
        return ZDG_ERR_CHOICE;
    if (zdg_choice_reason(st, &node->choice[index]) != ZDG_OPEN)
        return ZDG_ERR_LOCKED;
    zdg_state next = *st;
    rc = zdg_apply_list(&next, node->choice[index].effect,
                        node->choice[index].effect_count);
    if (rc != ZDG_OK)
        return rc;
    rc = enter_node(&next, graph, node->choice[index].target);
    if (rc != ZDG_OK)
        return rc;
    *st = next;
    return ZDG_OK;
}

int zdg_advance(const zdg_graph *graph, zdg_state *st)
{
    if (!graph || !st)
        return ZDG_ERR_NULL;
    int rc = zdg_graph_span(graph);
    if (rc != ZDG_OK)
        return rc;
    if (zdg_state_alias(st, graph))
        return ZDG_ERR_ALIAS;
    if (st->ended)
        return ZDG_ERR_STATE;
    const zdg_node *node = zdg_find(graph, st->node_id);
    if (!node || node->choice_count != 0)
        return ZDG_ERR_STATE;
    zdg_state next = *st;
    rc = enter_node(&next, graph, node->next_node);
    if (rc != ZDG_OK)
        return rc;
    *st = next;
    return ZDG_OK;
}
