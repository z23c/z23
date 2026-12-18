/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zix_internal.h"

#include <string.h>

static size_t find_vehicle(const struct zix_junction *j, uint64_t id)
{
    size_t i = 0;
    while (i < j->count && j->queue[i].id != id) ++i;
    return i;
}

enum zix_status zix_arrive(struct zix_junction *j, struct zix_arrival arrival)
{
    if (!j || !arrival.id || !(zix_route_bit(j, arrival.route) & j->vehicles))
        return ZIX_INVALID;
    if (j->occupant == arrival.id || find_vehicle(j, arrival.id) != j->count)
        return ZIX_INVALID;
    if (j->count == ZIX_QUEUE_CAPACITY) return ZIX_FULL;
    j->queue[j->count++] = arrival;
    return ZIX_OK;
}

static bool priority_leg(const struct zix_junction *j, size_t i)
{
    return (j->cfg.priority_approaches & zix_approach_bit(j->queue[i].route.approach)) != 0;
}

static bool earlier(const struct zix_junction *j, size_t a, size_t b)
{
    if (priority_leg(j, a) != priority_leg(j, b)) return priority_leg(j, a);
    return j->queue[a].tick < j->queue[b].tick;
}

static bool same_group(const struct zix_junction *j, size_t a, size_t b)
{
    return j->queue[a].tick == j->queue[b].tick && priority_leg(j, a) == priority_leg(j, b);
}

static unsigned tied_legs(const struct zix_junction *j, size_t first)
{
    unsigned legs = 0;
    for (size_t i = 0; i < j->count; ++i)
        if (same_group(j, i, first)) legs |= zix_approach_bit(j->queue[i].route.approach);
    return legs;
}

static size_t stop_winner(const struct zix_junction *j)
{
    size_t first = 0;
    for (size_t i = 1; i < j->count; ++i)
        if (earlier(j, i, first)) first = i;

    unsigned legs = tied_legs(j, first);
    unsigned seen = 0;
    size_t winner = j->count;
    for (size_t i = 0; i < j->count; ++i) {
        if (!same_group(j, i, first)) continue;
        unsigned approach = j->queue[i].route.approach;
        unsigned leg = zix_approach_bit(approach);
        if (seen & leg) continue;
        seen |= leg;
        unsigned right = (approach + 3u) % 4u;
        if (legs != 15u && (legs & zix_approach_bit(right))) continue;
        if (winner == j->count || j->queue[i].id < j->queue[winner].id) winner = i;
    }
    return winner;
}

static bool can_enter(const struct zix_junction *j, size_t i, bool circulating)
{
    if (j->cfg.control == ZIX_SIGNALIZED) {
        unsigned bit = zix_route_bit(j, j->queue[i].route);
        return j->stage == ZIX_STAGE_GREEN && (j->active & bit);
    }
    if (j->cfg.control == ZIX_ROUNDABOUT) return !circulating;
    return i == stop_winner(j);
}

enum zix_status zix_request_entry(struct zix_junction *j, uint64_t id,
                                  bool exit_clear, bool circulating)
{
    if (!j || !id) return ZIX_INVALID;
    size_t i = find_vehicle(j, id);
    if (i == j->count) return ZIX_NOT_FOUND;
    if (!exit_clear || j->occupant || j->walking || !can_enter(j, i, circulating))
        return ZIX_DENIED;
    j->occupant = id;
    --j->count;
    memmove(&j->queue[i], &j->queue[i + 1], (j->count - i) * sizeof j->queue[0]);
    return ZIX_OK;
}

enum zix_status zix_release(struct zix_junction *j, uint64_t id)
{
    if (!j || !id) return ZIX_INVALID;
    if (j->occupant != id) return ZIX_NOT_FOUND;
    j->occupant = 0;
    return ZIX_OK;
}

static unsigned manual_crosswalk(const struct zix_junction *j, enum zix_approach leg)
{
    if (!j || j->cfg.control == ZIX_SIGNALIZED) return 0;
    return zix_route_bit(j, (struct zix_route){leg, ZIX_CROSSWALK});
}

enum zix_status zix_request_crosswalk(struct zix_junction *j, enum zix_approach leg)
{
    unsigned bit = manual_crosswalk(j, leg);
    if (!bit) return ZIX_INVALID;
    if (j->occupant || (j->walking & bit)) return ZIX_DENIED;
    j->walking |= bit;
    return ZIX_OK;
}

enum zix_status zix_release_crosswalk(struct zix_junction *j, enum zix_approach leg)
{
    unsigned bit = manual_crosswalk(j, leg);
    if (!bit) return ZIX_INVALID;
    if (!(j->walking & bit)) return ZIX_NOT_FOUND;
    j->walking &= ~bit;
    return ZIX_OK;
}
