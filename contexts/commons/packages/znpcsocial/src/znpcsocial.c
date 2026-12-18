/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

#include <math.h>
#include <string.h>

static bool capacity_bytes(size_t count, size_t width, size_t *out)
{
    if (count > SIZE_MAX / width) return false;
    *out = count * width;
    return true;
}

bool znsoc__alias(const void *a, size_t a_size, const void *b, size_t b_size)
{
    uintptr_t ap, bp;
    if (!a || !b || !a_size || !b_size) return false;
    ap = (uintptr_t)a;
    bp = (uintptr_t)b;
    return ap <= bp ? bp - ap < a_size : ap - bp < b_size;
}

static bool score_valid(double value, double low, double high)
{
    return isfinite(value) && value >= low && value <= high;
}

static bool scores_valid(const znsoc_edge *e)
{
    return score_valid(e->affinity, -1.0, 1.0) && score_valid(e->trust, -1.0, 1.0) &&
           score_valid(e->respect, -1.0, 1.0) && score_valid(e->familiarity, 0.0, 1.0);
}

bool znsoc__edge_valid(const znsoc_edge *e)
{
    if (!e || e->from_id == e->to_id) return false;
    if (!scores_valid(e)) return false;
    if (!isfinite(e->last_interaction_s) || e->last_interaction_s < 0.0) return false;
    if ((unsigned)e->bond_kind > (unsigned)ZNSOC_ENEMY) return false;
    if (e->role_flags & ~(uint32_t)(ZNSOC_ROLE_FAMILY | ZNSOC_ROLE_COWORKER)) return false;
    if (e->last_event_kind > (uint32_t)ZNSOC_EVENT_COUNT) return false;
    return e->repeat_count <= ZNSOC_SPAM_LIMIT + 1u;
}

bool znsoc__gossip_valid(const znsoc_gossip *g)
{
    if (!g || !g->id || g->knower_id == g->subject_id || g->origin_id == g->subject_id)
        return false;
    if (!score_valid(g->affinity_delta, -2.0, 2.0) ||
        !score_valid(g->trust_delta, -2.0, 2.0) ||
        !score_valid(g->respect_delta, -2.0, 2.0)) return false;
    if (!isfinite(g->created_s) || g->created_s < 0.0) return false;
    return g->hop_count <= ZNSOC_GOSSIP_MAX_HOPS;
}

static bool edges_valid(const znsoc_graph *g)
{
    for (size_t i = 0; i < g->edge_count; ++i) {
        const znsoc_edge *e = &g->edges[i];
        if (!znsoc__edge_valid(e) || e->last_interaction_s > g->time_s) return false;
        for (size_t j = 0; j < i; ++j)
            if (g->edges[j].from_id == e->from_id && g->edges[j].to_id == e->to_id)
                return false;
    }
    return true;
}

static bool gossip_valid(const znsoc_graph *g, uint64_t *maximum)
{
    uint64_t largest = 0;
    for (size_t i = 0; i < g->gossip_count; ++i) {
        const znsoc_gossip *r = &g->gossip[i];
        if (!znsoc__gossip_valid(r) || r->created_s > g->time_s) return false;
        if (r->id > largest) largest = r->id;
        for (size_t j = 0; j < i; ++j)
            if (g->gossip[j].id == r->id && g->gossip[j].knower_id == r->knower_id)
                return false;
    }
    *maximum = largest;
    return true;
}

static bool storage_valid(const znsoc_graph *g)
{
    size_t edge_bytes, gossip_bytes;
    if (!g || !g->edges || !g->gossip || !g->edge_capacity || !g->gossip_capacity)
        return false;
    if (g->edge_count > g->edge_capacity || g->gossip_count > g->gossip_capacity)
        return false;
    if (!capacity_bytes(g->edge_capacity, sizeof *g->edges, &edge_bytes) ||
        !capacity_bytes(g->gossip_capacity, sizeof *g->gossip, &gossip_bytes))
        return false;
    return !znsoc__alias(g->edges, edge_bytes, g->gossip, gossip_bytes) &&
           !znsoc__alias(g, sizeof *g, g->edges, edge_bytes) &&
           !znsoc__alias(g, sizeof *g, g->gossip, gossip_bytes);
}

bool znsoc__graph_valid(const znsoc_graph *g)
{
    uint64_t largest;
    if (!storage_valid(g)) return false;
    if (!isfinite(g->time_s) || g->time_s < 0.0 || !g->next_gossip_id) return false;
    if (!edges_valid(g) || !gossip_valid(g, &largest)) return false;
    return g->next_gossip_id > largest;
}

znsoc_edge *znsoc__find(znsoc_graph *g, uint64_t from_id, uint64_t to_id)
{
    for (size_t i = 0; i < g->edge_count; ++i)
        if (g->edges[i].from_id == from_id && g->edges[i].to_id == to_id)
            return &g->edges[i];
    return NULL;
}

const znsoc_edge *znsoc__find_const(const znsoc_graph *g, uint64_t from_id, uint64_t to_id)
{
    for (size_t i = 0; i < g->edge_count; ++i)
        if (g->edges[i].from_id == from_id && g->edges[i].to_id == to_id)
            return &g->edges[i];
    return NULL;
}

znsoc_err znsoc_init(znsoc_graph *g, znsoc_edge *edges, size_t edge_capacity,
                     znsoc_gossip *gossip, size_t gossip_capacity)
{
    size_t edge_bytes, gossip_bytes;
    if (!g || !edges || !gossip || !edge_capacity || !gossip_capacity)
        return ZNSOC_INVALID_ARG;
    if (!capacity_bytes(edge_capacity, sizeof *edges, &edge_bytes) ||
        !capacity_bytes(gossip_capacity, sizeof *gossip, &gossip_bytes))
        return ZNSOC_OVERFLOW;
    if (znsoc__alias(g, sizeof *g, edges, edge_bytes) ||
        znsoc__alias(g, sizeof *g, gossip, gossip_bytes) ||
        znsoc__alias(edges, edge_bytes, gossip, gossip_bytes)) return ZNSOC_INVALID_ARG;
    *g = (znsoc_graph){.edges = edges, .edge_capacity = edge_capacity,
                       .gossip = gossip, .gossip_capacity = gossip_capacity,
                       .next_gossip_id = 1};
    return ZNSOC_OK;
}

const char *znsoc_err_str(znsoc_err error)
{
    static const char *const names[] = {"OK", "INVALID_ARG", "OUT_OF_RANGE", "CAPACITY",
                                       "NOT_FOUND", "CORRUPT", "OVERFLOW", "UNSUPPORTED"};
    return (unsigned)error < sizeof names / sizeof names[0] ? names[error] : "UNKNOWN";
}

znsoc_err znsoc_get_edge(const znsoc_graph *g, uint64_t from_id, uint64_t to_id,
                         znsoc_edge *out)
{
    const znsoc_edge *edge;
    if (!znsoc__graph_valid(g) || !out || from_id == to_id) return ZNSOC_INVALID_ARG;
    if (znsoc__alias(out, sizeof *out, g, sizeof *g) ||
        znsoc__alias(out, sizeof *out, g->edges, g->edge_capacity * sizeof *g->edges) ||
        znsoc__alias(out, sizeof *out, g->gossip, g->gossip_capacity * sizeof *g->gossip))
        return ZNSOC_INVALID_ARG;
    edge = znsoc__find_const(g, from_id, to_id);
    if (!edge) return ZNSOC_NOT_FOUND;
    *out = *edge;
    return ZNSOC_OK;
}

znsoc_err znsoc_put_edge(znsoc_graph *g, const znsoc_edge *input)
{
    znsoc_edge next, *old;
    if (!znsoc__graph_valid(g) || !input) return ZNSOC_INVALID_ARG;
    next = *input;
    if (!znsoc__edge_valid(&next)) return ZNSOC_OUT_OF_RANGE;
    if (next.last_interaction_s < g->time_s) return ZNSOC_OUT_OF_RANGE;
    old = znsoc__find(g, next.from_id, next.to_id);
    if (!old && g->edge_count == g->edge_capacity) return ZNSOC_CAPACITY;
    znsoc__normalize_bond(&next);
    if (old) *old = next;
    else g->edges[g->edge_count++] = next;
    if (next.last_interaction_s > g->time_s) g->time_s = next.last_interaction_s;
    return ZNSOC_OK;
}

double znsoc__clamp(double value, double low, double high)
{
    if (value < low) return low;
    if (value > high) return high;
    return value;
}
