/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zdialogue_util.h"

#include <stdint.h>
#include <string.h>

uint64_t zdg_bit(uint16_t id)
{
    if (id < 1 || id > ZDG_ID_MAX)
        return 0;
    return UINT64_C(1) << (id - 1);
}

const zdg_node *zdg_find(const zdg_graph *graph, uint16_t id)
{
    if (!graph || !graph->nodes || id == 0)
        return NULL;
    uint16_t i = 0;
    while (i < graph->count) {
        if (graph->nodes[i].id == id)
            return &graph->nodes[i];
        i++;
    }
    return NULL;
}

int zdg_overlap(const void *a, size_t a_n, const void *b, size_t b_n)
{
    if (!a || !b || a_n == 0 || b_n == 0)
        return 0;
    uintptr_t aa = (uintptr_t)a;
    uintptr_t bb = (uintptr_t)b;
    if (a_n > UINTPTR_MAX - aa || b_n > UINTPTR_MAX - bb)
        return 1;
    if (aa < bb + b_n && bb < aa + a_n)
        return 1;
    return 0;
}

int zdg_graph_span(const zdg_graph *graph)
{
    if (!graph)
        return ZDG_ERR_NULL;
    if (graph->count == 0)
        return ZDG_ERR_EMPTY;
    if (!graph->nodes)
        return ZDG_ERR_NULL;
    if (graph->count > ZDG_NODES)
        return ZDG_ERR_RANGE;
    return ZDG_OK;
}

int zdg_graph_alias(const zdg_graph *graph, const void *ptr, size_t bytes)
{
    if (!graph)
        return 0;
    if (zdg_overlap(ptr, bytes, graph, sizeof *graph))
        return 1;
    size_t nodes = (size_t)graph->count * sizeof(zdg_node);
    return zdg_overlap(ptr, bytes, graph->nodes, nodes);
}

int zdg_state_alias(const zdg_state *st, const zdg_graph *graph)
{
    return zdg_graph_alias(graph, st, sizeof *st);
}

static uint64_t mix(uint64_t hash, uint64_t value, unsigned bytes)
{
    unsigned i = 0;
    while (i < bytes) {
        hash ^= value & 255u;
        hash *= UINT64_C(1099511628211);
        value >>= 8;
        i++;
    }
    return hash;
}

uint64_t zdg_digest(const zdg_state *st)
{
    if (!st)
        return 0;
    uint64_t hash = UINT64_C(14695981039346656037);
    hash = mix(hash, st->node_id, 2);
    hash = mix(hash, st->ended, 1);
    hash = mix(hash, st->flags, 8);
    hash = mix(hash, st->visited, 8);
    unsigned i = 0;
    while (i < ZDG_VARS) {
        hash = mix(hash, (uint32_t)st->var[i], 4);
        i++;
    }
    return mix(hash, st->steps, 4);
}

int zdg_begin(zdg_state *st, const zdg_graph *graph)
{
    if (!st || !graph)
        return ZDG_ERR_NULL;
    int rc = zdg_graph_span(graph);
    if (rc != ZDG_OK)
        return rc;
    if (zdg_state_alias(st, graph))
        return ZDG_ERR_ALIAS;
    const zdg_node *node = zdg_find(graph, graph->start_id);
    if (!node)
        return ZDG_ERR_GRAPH;
    zdg_state next;
    memset(&next, 0, sizeof next);
    next.node_id = node->id;
    next.visited = zdg_bit(node->id);
    rc = zdg_apply_list(&next, node->effect, node->effect_count);
    if (rc != ZDG_OK)
        return rc;
    *st = next;
    return ZDG_OK;
}

const zdg_node *zdg_at(const zdg_graph *graph, const zdg_state *st)
{
    if (!graph || !st || st->ended)
        return NULL;
    return zdg_find(graph, st->node_id);
}

static int offer_args(const zdg_graph *graph, const zdg_state *st,
                      zdg_offer *out, uint32_t cap, uint32_t *count)
{
    if (!count)
        return ZDG_ERR_NULL;
    size_t bytes = (size_t)cap * sizeof *out;
    if (zdg_graph_alias(graph, count, sizeof *count) ||
        zdg_overlap(count, sizeof *count, st, sizeof *st) ||
        zdg_overlap(count, sizeof *count, out, bytes))
        return ZDG_ERR_ALIAS;
    *count = 0;
    if (!graph || !st)
        return ZDG_ERR_NULL;
    if (cap > 0 && !out)
        return ZDG_ERR_NULL;
    int rc = zdg_graph_span(graph);
    if (rc != ZDG_OK)
        return rc;
    if (zdg_graph_alias(graph, out, bytes) || zdg_overlap(out, bytes, st, sizeof *st))
        return ZDG_ERR_ALIAS;
    return ZDG_OK;
}

static uint32_t offer_need(const zdg_state *st, const zdg_node *node,
                           int keep_locked)
{
    uint32_t need = 0;
    uint8_t i = 0;
    while (i < node->choice_count) {
        int open = zdg_choice_reason(st, &node->choice[i]) == ZDG_OPEN;
        if (open || keep_locked)
            need++;
        i++;
    }
    return need;
}

static void offer_write(const zdg_state *st, const zdg_node *node,
                        zdg_offer *out, int keep_locked)
{
    uint32_t n = 0;
    uint8_t i = 0;
    while (i < node->choice_count) {
        int reason = zdg_choice_reason(st, &node->choice[i]);
        int open = reason == ZDG_OPEN;
        if (open || keep_locked) {
            out[n].index = i;
            out[n].open = (uint8_t)open;
            out[n].reason = (uint8_t)reason;
            out[n].text_id = node->choice[i].text_id;
            out[n].target = node->choice[i].target;
            n++;
        }
        i++;
    }
}

int zdg_offers(const zdg_graph *graph, const zdg_state *st, zdg_offer *out,
               uint32_t cap, uint32_t *count, int keep_locked)
{
    int rc = offer_args(graph, st, out, cap, count);
    if (rc != ZDG_OK)
        return rc;
    const zdg_node *node = zdg_at(graph, st);
    if (!node)
        return ZDG_ERR_STATE;
    if (node->choice_count > ZDG_CHOICES)
        return ZDG_ERR_RANGE;
    uint32_t need = offer_need(st, node, keep_locked);
    if (need > cap)
        return ZDG_ERR_FULL;
    offer_write(st, node, out, keep_locked);
    *count = need;
    return ZDG_OK;
}
