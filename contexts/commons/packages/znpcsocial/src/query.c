/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

#include <math.h>

static double opinion(const znsoc_edge *edge)
{
    return edge->affinity + edge->trust + edge->respect;
}

static bool output_disjoint(const znsoc_graph *g, const void *out, size_t bytes,
                            const void *count)
{
    if (znsoc__alias(out, bytes, g, sizeof *g) || znsoc__alias(count, sizeof(size_t), g, sizeof *g))
        return false;
    if (znsoc__alias(out, bytes, g->edges, g->edge_capacity * sizeof *g->edges) ||
        znsoc__alias(count, sizeof(size_t), g->edges, g->edge_capacity * sizeof *g->edges))
        return false;
    if (znsoc__alias(out, bytes, g->gossip, g->gossip_capacity * sizeof *g->gossip) ||
        znsoc__alias(count, sizeof(size_t), g->gossip, g->gossip_capacity * sizeof *g->gossip))
        return false;
    return !znsoc__alias(out, bytes, count, sizeof(size_t));
}

static bool better(double score, uint64_t id, double other, uint64_t other_id, bool enemies)
{
    if (score == other) return id < other_id;
    return enemies ? score < other : score > other;
}

static void insert_ranked(const znsoc_graph *g, uint64_t owner, const znsoc_edge *edge,
                          uint64_t *out, size_t *count, size_t top_k, bool enemies)
{
    double score = opinion(edge);
    size_t at = *count;
    if (*count < top_k) ++*count;
    else if (!better(score, edge->to_id,
                     opinion(znsoc__find_const(g, owner, out[top_k - 1])),
                     out[top_k - 1], enemies)) return;
    else at = top_k - 1;
    while (at) {
        uint64_t previous = out[at - 1];
        double previous_score = opinion(znsoc__find_const(g, owner, previous));
        if (!better(score, edge->to_id, previous_score, previous, enemies)) break;
        out[at] = previous;
        --at;
    }
    out[at] = edge->to_id;
}

static znsoc_err query(const znsoc_graph *g, uint64_t id, uint64_t *out, size_t top_k,
                       size_t capacity, size_t *out_count, bool enemies)
{
    size_t count = 0;
    if (!znsoc__graph_valid(g) || !out || !out_count) return ZNSOC_INVALID_ARG;
    if (capacity > SIZE_MAX / sizeof *out) return ZNSOC_OVERFLOW;
    if (!output_disjoint(g, out, capacity * sizeof *out, out_count)) return ZNSOC_INVALID_ARG;
    if (top_k > capacity) return ZNSOC_CAPACITY;
    for (size_t i = 0; i < g->edge_count; ++i) {
        const znsoc_edge *edge = &g->edges[i];
        double score;
        if (edge->from_id != id) continue;
        score = opinion(edge);
        if ((!enemies && score <= 0.0) || (enemies && score >= 0.0)) continue;
        if (!top_k) continue;
        insert_ranked(g, id, edge, out, &count, top_k, enemies);
    }
    *out_count = count;
    return ZNSOC_OK;
}

znsoc_err znsoc_query_allies(const znsoc_graph *g, uint64_t id, uint64_t *out,
                             size_t top_k, size_t capacity, size_t *out_count)
{
    return query(g, id, out, top_k, capacity, out_count, false);
}

znsoc_err znsoc_query_enemies(const znsoc_graph *g, uint64_t id, uint64_t *out,
                              size_t top_k, size_t capacity, size_t *out_count)
{
    return query(g, id, out, top_k, capacity, out_count, true);
}

static znsoc_err validate_faction(const znsoc_graph *g,
                                  const znsoc_faction_member *members, size_t count,
                                  const znsoc_standing *out)
{
    if (!znsoc__graph_valid(g) || !members || !out || !count) return ZNSOC_INVALID_ARG;
    if (count > SIZE_MAX / sizeof *members) return ZNSOC_OVERFLOW;
    if (!output_disjoint(g, members, count * sizeof *members, out)) return ZNSOC_INVALID_ARG;
    if (znsoc__alias(members, count * sizeof *members, out, sizeof *out) ||
        znsoc__alias(out, sizeof *out, g, sizeof *g) ||
        znsoc__alias(out, sizeof *out, g->edges, g->edge_capacity * sizeof *g->edges) ||
        znsoc__alias(out, sizeof *out, g->gossip, g->gossip_capacity * sizeof *g->gossip))
        return ZNSOC_INVALID_ARG;
    return ZNSOC_OK;
}

static void add_opinion(const znsoc_graph *g, uint64_t subject, uint64_t member,
                        double weight, znsoc_standing *standing)
{
    const znsoc_edge *edge = znsoc__find_const(g, member, subject);
    if (edge) {
        standing->affinity += weight * edge->affinity;
        standing->trust += weight * edge->trust;
        standing->respect += weight * edge->respect;
    }
    standing->total_weight += weight;
    ++standing->contributors;
}

znsoc_err znsoc_faction_standing(const znsoc_graph *g, uint64_t subject_id,
                                 const znsoc_faction_member *members, size_t count,
                                 znsoc_standing *out)
{
    znsoc_standing next = {0};
    znsoc_err error = validate_faction(g, members, count, out);
    if (error != ZNSOC_OK) return error;
    for (size_t i = 0; i < count; ++i) {
        if (!isfinite(members[i].weight) || members[i].weight < 0.0) return ZNSOC_OUT_OF_RANGE;
        for (size_t j = 0; j < i; ++j)
            if (members[j].id == members[i].id) return ZNSOC_INVALID_ARG;
        if (members[i].id != subject_id)
            add_opinion(g, subject_id, members[i].id, members[i].weight, &next);
        if (!isfinite(next.total_weight) || !isfinite(next.affinity) ||
            !isfinite(next.trust) || !isfinite(next.respect)) return ZNSOC_OVERFLOW;
    }
    if (next.total_weight <= 0.0) return ZNSOC_OUT_OF_RANGE;
    next.affinity /= next.total_weight;
    next.trust /= next.total_weight;
    next.respect /= next.total_weight;
    next.score = (next.affinity + next.trust + next.respect) / 3.0;
    *out = next;
    return ZNSOC_OK;
}
