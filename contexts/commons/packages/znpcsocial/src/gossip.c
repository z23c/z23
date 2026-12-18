/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

#include <math.h>

static bool known(const znsoc_graph *g, uint64_t knower, uint64_t id)
{
    for (size_t i = 0; i < g->gossip_count; ++i)
        if (g->gossip[i].knower_id == knower && g->gossip[i].id == id) return true;
    return false;
}

static bool eligible(const znsoc_graph *g, uint64_t teller, uint64_t listener,
                     const znsoc_gossip *rumor)
{
    if (rumor->knower_id != teller || rumor->subject_id == listener ||
        rumor->subject_id == teller) return false;
    if (rumor->hop_count >= ZNSOC_GOSSIP_MAX_HOPS) return false;
    return !known(g, listener, rumor->id);
}

static znsoc_err validate_step(const znsoc_graph *g, uint64_t teller, uint64_t listener,
                               double timestamp, double attenuation, const size_t *shared)
{
    if (!znsoc__graph_valid(g) || !shared || teller == listener) return ZNSOC_INVALID_ARG;
    if (!isfinite(timestamp) || !isfinite(attenuation)) return ZNSOC_OUT_OF_RANGE;
    if (timestamp < g->time_s || attenuation <= 0.0 || attenuation >= 1.0)
        return ZNSOC_OUT_OF_RANGE;
    if (znsoc__alias(shared, sizeof *shared, g, sizeof *g) ||
        znsoc__alias(shared, sizeof *shared, g->edges, g->edge_capacity * sizeof *g->edges) ||
        znsoc__alias(shared, sizeof *shared, g->gossip,
                     g->gossip_capacity * sizeof *g->gossip)) return ZNSOC_INVALID_ARG;
    return ZNSOC_OK;
}

static bool earlier_subject(const znsoc_graph *g, size_t before, uint64_t teller,
                            uint64_t listener, uint64_t subject)
{
    for (size_t i = 0; i < before; ++i)
        if (g->gossip[i].subject_id == subject && eligible(g, teller, listener, &g->gossip[i]))
            return true;
    return false;
}

static znsoc_err preflight(const znsoc_graph *g, uint64_t teller, uint64_t listener,
                           size_t *shares)
{
    size_t new_edges = 0;
    *shares = 0;
    for (size_t i = 0; i < g->gossip_count; ++i) {
        const znsoc_gossip *r = &g->gossip[i];
        if (!eligible(g, teller, listener, r)) continue;
        ++*shares;
        if (!znsoc__find_const(g, listener, r->subject_id) &&
            !earlier_subject(g, i, teller, listener, r->subject_id)) ++new_edges;
    }
    if (*shares > g->gossip_capacity - g->gossip_count ||
        new_edges > g->edge_capacity - g->edge_count) return ZNSOC_CAPACITY;
    return ZNSOC_OK;
}

static void shift_opinion(znsoc_edge *edge, const znsoc_gossip *rumor,
                          double scale, double timestamp)
{
    edge->affinity = znsoc__clamp(edge->affinity + rumor->affinity_delta * scale, -1.0, 1.0);
    edge->trust = znsoc__clamp(edge->trust + rumor->trust_delta * scale, -1.0, 1.0);
    edge->respect = znsoc__clamp(edge->respect + rumor->respect_delta * scale, -1.0, 1.0);
    edge->familiarity = znsoc__clamp(edge->familiarity + 0.02 * scale, 0.0, 1.0);
    edge->last_interaction_s = timestamp;
    znsoc__normalize_bond(edge);
}

static void share_one(znsoc_graph *g, uint64_t listener, const znsoc_gossip *source,
                      double trust, double attenuation, double timestamp)
{
    double scale = trust * attenuation;
    znsoc_gossip next = *source;
    znsoc_edge *opinion = znsoc__find(g, listener, source->subject_id);
    if (!opinion) {
        opinion = &g->edges[g->edge_count++];
        *opinion = (znsoc_edge){.from_id = listener, .to_id = source->subject_id,
                                .last_event_kind = ZNSOC_EVENT_COUNT};
    }
    shift_opinion(opinion, source, scale, timestamp);
    next.knower_id = listener;
    next.affinity_delta *= scale;
    next.trust_delta *= scale;
    next.respect_delta *= scale;
    ++next.hop_count;
    g->gossip[g->gossip_count++] = next;
}

znsoc_err znsoc_step_gossip(znsoc_graph *g, uint64_t teller_id, uint64_t listener_id,
                            double timestamp_s, double attenuation, size_t *out_shared)
{
    const znsoc_edge *relationship;
    znsoc_err error = validate_step(g, teller_id, listener_id, timestamp_s,
                                    attenuation, out_shared);
    size_t source_count, shares;
    double trust;
    if (error != ZNSOC_OK) return error;
    relationship = znsoc__find_const(g, listener_id, teller_id);
    if (!relationship || relationship->trust <= ZNSOC_GOSSIP_MIN_TRUST) {
        g->time_s = timestamp_s;
        *out_shared = 0;
        return ZNSOC_OK;
    }
    trust = relationship->trust;
    source_count = g->gossip_count;
    error = preflight(g, teller_id, listener_id, &shares);
    if (error != ZNSOC_OK) return error;
    for (size_t i = 0; i < source_count; ++i) {
        znsoc_gossip source = g->gossip[i];
        if (eligible(g, teller_id, listener_id, &source))
            share_one(g, listener_id, &source, trust, attenuation, timestamp_s);
    }
    g->time_s = timestamp_s;
    *out_shared = shares;
    return ZNSOC_OK;
}
