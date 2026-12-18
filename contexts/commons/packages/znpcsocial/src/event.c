/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

#include <math.h>

static const double effects[ZNSOC_EVENT_COUNT][4] = {
    [ZNSOC_GREET] = {0.06, 0.015, 0.005, 0.05},
    [ZNSOC_HELP] = {0.20, 0.16, 0.10, 0.12},
    [ZNSOC_GIFT] = {0.14, 0.06, 0.03, 0.06},
    [ZNSOC_INSULT] = {-0.22, -0.08, -0.16, 0.05},
    [ZNSOC_BETRAY] = {-0.90, -1.50, -0.60, 0.10},
    [ZNSOC_DEFEND] = {0.26, 0.24, 0.20, 0.12},
    [ZNSOC_WITNESS_CRIME] = {-0.35, -0.45, -0.30, 0.08},
    [ZNSOC_TRADE_FAIR] = {0.10, 0.14, 0.12, 0.10}
};

static znsoc_err validate_event(const znsoc_graph *g, const znsoc_event *event)
{
    if (!znsoc__graph_valid(g) || !event) return ZNSOC_INVALID_ARG;
    if ((unsigned)event->kind >= (unsigned)ZNSOC_EVENT_COUNT ||
        event->actor_id == event->target_id) return ZNSOC_INVALID_ARG;
    if (!isfinite(event->timestamp_s) || !isfinite(event->strength))
        return ZNSOC_OUT_OF_RANGE;
    if (event->timestamp_s < g->time_s || event->strength <= 0.0 ||
        event->strength > 1.0) return ZNSOC_OUT_OF_RANGE;
    return ZNSOC_OK;
}

static double event_scale(const znsoc_edge *edge, znsoc_event_kind kind, double strength)
{
    bool negative = kind == ZNSOC_INSULT || kind == ZNSOC_BETRAY ||
                    kind == ZNSOC_WITNESS_CRIME;
    if (negative) return strength;
    if (edge->repeat_count > ZNSOC_SPAM_LIMIT) return 0.0;
    return strength / edge->repeat_count;
}

static void advance_repetition(znsoc_edge *edge, znsoc_event_kind kind)
{
    if (edge->interaction_count && edge->last_event_kind == (uint32_t)kind) {
        if (edge->repeat_count <= ZNSOC_SPAM_LIMIT) ++edge->repeat_count;
    } else {
        edge->repeat_count = 1;
    }
    edge->last_event_kind = (uint32_t)kind;
}

static bool salient(double affinity, double trust, double respect)
{
    return fabs(affinity) >= 0.12 || fabs(trust) >= 0.12 || fabs(respect) >= 0.12;
}

static znsoc_err check_rumor_room(const znsoc_graph *g, bool needed)
{
    if (!needed) return ZNSOC_OK;
    if (g->gossip_count == g->gossip_capacity) return ZNSOC_CAPACITY;
    if (!g->next_gossip_id || g->next_gossip_id == UINT64_MAX) return ZNSOC_OVERFLOW;
    return ZNSOC_OK;
}

znsoc_err znsoc_apply_event(znsoc_graph *g, const znsoc_event *event)
{
    znsoc_edge next = {.from_id = 0, .to_id = 0, .last_event_kind = ZNSOC_EVENT_COUNT};
    const znsoc_edge *old;
    znsoc_err error = validate_event(g, event);
    double old_affinity, old_trust, old_respect, da, dt, dr, scale;
    znsoc_gossip rumor;
    if (error != ZNSOC_OK) return error;
    next.from_id = event->target_id;
    next.to_id = event->actor_id;
    old = znsoc__find_const(g, next.from_id, next.to_id);
    if (!old && g->edge_count == g->edge_capacity) return ZNSOC_CAPACITY;
    if (old) next = *old;
    if (next.interaction_count == UINT64_MAX) return ZNSOC_OVERFLOW;
    old_affinity = next.affinity;
    old_trust = next.trust;
    old_respect = next.respect;
    advance_repetition(&next, event->kind);
    scale = event_scale(&next, event->kind, event->strength);
    next.affinity = znsoc__clamp(next.affinity + effects[event->kind][0] * scale, -1.0, 1.0);
    next.trust += effects[event->kind][1] * scale *
                  (old_trust < 0.0 && effects[event->kind][1] > 0.0 ? 0.2 : 1.0);
    next.trust = znsoc__clamp(next.trust, -1.0, 1.0);
    next.respect = znsoc__clamp(next.respect + effects[event->kind][2] * scale, -1.0, 1.0);
    next.familiarity = znsoc__clamp(next.familiarity + effects[event->kind][3] * scale,
                                    0.0, 1.0);
    da = next.affinity - old_affinity;
    dt = next.trust - old_trust;
    dr = next.respect - old_respect;
    error = check_rumor_room(g, salient(da, dt, dr));
    if (error != ZNSOC_OK) return error;
    next.last_interaction_s = event->timestamp_s;
    ++next.interaction_count;
    znsoc__normalize_bond(&next);
    old = znsoc__find_const(g, next.from_id, next.to_id);
    if (old) g->edges[old - g->edges] = next;
    else g->edges[g->edge_count++] = next;
    g->time_s = event->timestamp_s;
    if (!salient(da, dt, dr)) return ZNSOC_OK;
    rumor = (znsoc_gossip){.id = g->next_gossip_id++, .knower_id = event->target_id,
                           .subject_id = event->actor_id, .origin_id = event->target_id,
                           .affinity_delta = da, .trust_delta = dt, .respect_delta = dr,
                           .created_s = event->timestamp_s};
    g->gossip[g->gossip_count++] = rumor;
    return ZNSOC_OK;
}
