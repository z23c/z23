/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

#include <math.h>

static bool explicit_role(znsoc_edge *e)
{
    if (e->role_flags & ZNSOC_ROLE_FAMILY) e->bond_kind = ZNSOC_FAMILY;
    else if (e->role_flags & ZNSOC_ROLE_COWORKER) e->bond_kind = ZNSOC_COWORKER;
    else return false;
    return true;
}

static bool hostile_still_applies(const znsoc_edge *e)
{
    if (e->bond_kind == ZNSOC_ENEMY)
        return e->affinity <= -0.45 || e->trust <= -0.45;
    if (e->bond_kind == ZNSOC_RIVAL)
        return e->affinity <= -0.10 || e->trust <= -0.15;
    return false;
}

static bool classify_hostile(znsoc_edge *e)
{
    if (e->affinity <= -0.65 || e->trust <= -0.65) e->bond_kind = ZNSOC_ENEMY;
    else if (e->affinity <= -0.25 || e->trust <= -0.30) e->bond_kind = ZNSOC_RIVAL;
    else return false;
    return true;
}

static void classify_positive(znsoc_edge *e)
{
    znsoc_bond_kind old = e->bond_kind;
    e->bond_kind = ZNSOC_STRANGER;
    if (old == ZNSOC_FRIEND && e->affinity >= 0.40 && e->trust >= 0.20 &&
        e->familiarity >= 0.25) e->bond_kind = ZNSOC_FRIEND;
    else if (e->affinity >= 0.55 && e->trust >= 0.35 && e->familiarity >= 0.35)
        e->bond_kind = ZNSOC_FRIEND;
    else if (old == ZNSOC_ACQUAINTANCE &&
             (e->familiarity >= 0.06 || e->affinity >= 0.08)) e->bond_kind = ZNSOC_ACQUAINTANCE;
    else if (e->familiarity >= 0.12 || e->affinity >= 0.15)
        e->bond_kind = ZNSOC_ACQUAINTANCE;
}

void znsoc__normalize_bond(znsoc_edge *e)
{
    if (explicit_role(e)) return;
    if (e->affinity <= -0.65 || e->trust <= -0.65) {
        e->bond_kind = ZNSOC_ENEMY;
        return;
    }
    if (hostile_still_applies(e)) return;
    if (classify_hostile(e)) return;
    classify_positive(e);
}

static znsoc_err changed_edge(znsoc_graph *g, const znsoc_edge *next)
{
    znsoc_edge *old = znsoc__find(g, next->from_id, next->to_id);
    if (!old && g->edge_count == g->edge_capacity) return ZNSOC_CAPACITY;
    if (old) *old = *next;
    else g->edges[g->edge_count++] = *next;
    g->time_s = next->last_interaction_s;
    return ZNSOC_OK;
}

znsoc_err znsoc_adjust(znsoc_graph *g, uint64_t from_id, uint64_t to_id,
                       double affinity_delta, double trust_delta, double respect_delta,
                       double familiarity_delta, double timestamp_s)
{
    znsoc_edge next = {.from_id = from_id, .to_id = to_id,
                       .last_event_kind = ZNSOC_EVENT_COUNT};
    const znsoc_edge *old;
    if (!znsoc__graph_valid(g) || from_id == to_id) return ZNSOC_INVALID_ARG;
    if (!isfinite(affinity_delta) || !isfinite(trust_delta) || !isfinite(respect_delta) ||
        !isfinite(familiarity_delta) || !isfinite(timestamp_s)) return ZNSOC_OUT_OF_RANGE;
    if (timestamp_s < g->time_s) return ZNSOC_OUT_OF_RANGE;
    old = znsoc__find_const(g, from_id, to_id);
    if (old) next = *old;
    if (next.interaction_count == UINT64_MAX) return ZNSOC_OVERFLOW;
    next.affinity += affinity_delta;
    next.trust += trust_delta;
    next.respect += respect_delta;
    next.familiarity += familiarity_delta;
    next.last_interaction_s = timestamp_s;
    ++next.interaction_count;
    if (!znsoc__edge_valid(&next)) return ZNSOC_OUT_OF_RANGE;
    znsoc__normalize_bond(&next);
    return changed_edge(g, &next);
}

znsoc_err znsoc_set_roles(znsoc_graph *g, uint64_t from_id, uint64_t to_id,
                          uint32_t role_flags, double timestamp_s)
{
    znsoc_edge next = {.from_id = from_id, .to_id = to_id,
                       .last_event_kind = ZNSOC_EVENT_COUNT};
    const znsoc_edge *old;
    if (!znsoc__graph_valid(g) || from_id == to_id) return ZNSOC_INVALID_ARG;
    if (role_flags & ~(uint32_t)(ZNSOC_ROLE_FAMILY | ZNSOC_ROLE_COWORKER))
        return ZNSOC_OUT_OF_RANGE;
    if (!isfinite(timestamp_s) || timestamp_s < g->time_s) return ZNSOC_OUT_OF_RANGE;
    old = znsoc__find_const(g, from_id, to_id);
    if (old) next = *old;
    next.role_flags = role_flags;
    next.last_interaction_s = timestamp_s;
    znsoc__normalize_bond(&next);
    return changed_edge(g, &next);
}

static double cooling_fraction(double elapsed, double tau)
{
    double ratio = elapsed / tau;
    if (!isfinite(ratio) || ratio >= 709.0) return 1.0;
    return -expm1(-ratio);
}

static void cool_edge(znsoc_edge *e, double elapsed)
{
    double tau = 7.0 * 86400.0 * (1.0 + 9.0 * e->familiarity);
    double trust_fraction;
    if (e->role_flags & ZNSOC_ROLE_FAMILY) tau *= 8.0;
    else if (e->bond_kind == ZNSOC_FRIEND) tau *= 2.0;
    {
        double fraction = cooling_fraction(elapsed, tau);
        e->affinity -= e->affinity * fraction;
        e->respect -= e->respect * fraction;
        e->familiarity -= e->familiarity * 0.1 * fraction;
        trust_fraction = fraction * (e->trust < 0.0 ? 0.2 : 1.0);
        e->trust -= e->trust * trust_fraction;
    }
    znsoc__normalize_bond(e);
}

znsoc_err znsoc_decay(znsoc_graph *g, double elapsed_s)
{
    double later;
    if (!znsoc__graph_valid(g) || !isfinite(elapsed_s)) return ZNSOC_INVALID_ARG;
    if (elapsed_s < 0.0) return ZNSOC_OUT_OF_RANGE;
    later = g->time_s + elapsed_s;
    if (!isfinite(later)) return ZNSOC_OVERFLOW;
    if (elapsed_s == 0.0) return ZNSOC_OK;
    for (size_t i = 0; i < g->edge_count; ++i) cool_edge(&g->edges[i], elapsed_s);
    g->time_s = later;
    return ZNSOC_OK;
}
