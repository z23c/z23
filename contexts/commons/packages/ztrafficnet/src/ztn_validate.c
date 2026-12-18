/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "ztn_internal.h"
#include <math.h>

struct span {
    const void *data;
    size_t count, width;
};

static bool valid_span(struct span s)
{
    if (s.count == 0) return true;
    if (!s.data || s.count > SIZE_MAX / s.width) return false;
    return s.count * s.width - 1 <= UINTPTR_MAX - (uintptr_t)s.data;
}

static bool overlaps(struct span a, struct span b)
{
    if (!a.count || !b.count) return false;
    uintptr_t x = (uintptr_t)a.data, y = (uintptr_t)b.data;
    return x <= y ? y - x < a.count * a.width : x - y < b.count * b.width;
}

static bool disjoint(const struct span *spans, size_t count)
{
    for (size_t i = 0; i < count; ++i) {
        if (!valid_span(spans[i])) return false;
        for (size_t j = 0; j < i; ++j)
            if (overlaps(spans[i], spans[j])) return false;
    }
    return true;
}

static size_t edge_index(const ztn_net *net, uint32_t id)
{
    size_t lo = 0, hi = net->edge_count;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (net->edges[mid].edge_id < id) lo = mid + 1;
        else hi = mid;
    }
    if (lo < net->edge_count && net->edges[lo].edge_id == id) return lo;
    return ZTN_NONE;
}

size_t ztn_node_index(const ztn_net *net, uint32_t id)
{
    size_t lo = 0, hi = net->node_count;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (net->nodes[mid].node_id < id) lo = mid + 1;
        else hi = mid;
    }
    if (lo < net->node_count && net->nodes[lo].node_id == id) return lo;
    return ZTN_NONE;
}

static uint64_t turn_key(uint32_t in, uint32_t out)
{
    return ((uint64_t)in << 32) | out;
}

static uint64_t turn_entry_key(const ztn_turn *t)
{
    return turn_key(t->in_edge, t->out_edge);
}

const ztn_turn *ztn_lookup_turn(const ztn_net *net, uint32_t in, uint32_t out)
{
    uint64_t key = turn_key(in, out);
    size_t lo = 0, hi = net->turn_count;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (turn_entry_key(&net->turns[mid]) < key) lo = mid + 1;
        else hi = mid;
    }
    if (lo < net->turn_count && turn_entry_key(&net->turns[lo]) == key) return &net->turns[lo];
    return nullptr;
}

static bool canonical_order(const ztn_net *net)
{
    for (size_t i = 1; i < net->node_count; ++i)
        if (net->nodes[i - 1].node_id >= net->nodes[i].node_id) return false;
    for (size_t i = 1; i < net->edge_count; ++i)
        if (net->edges[i - 1].edge_id >= net->edges[i].edge_id) return false;
    for (size_t i = 1; i < net->turn_count; ++i)
        if (turn_entry_key(&net->turns[i - 1]) >= turn_entry_key(&net->turns[i])) return false;
    return true;
}

static double scaled_edge_time(const ztn_net *net, const ztn_edge *edge, double factor)
{
    int length_exp, speed_exp;
    double length = frexp(edge->length_m, &length_exp);
    double speed = frexp(edge->speed_limit_mps, &speed_exp);
    long time_exp = (long)length_exp - speed_exp;
    if (isfinite(factor)) {
        int factor_exp;
        double factor_fraction = frexp(factor, &factor_exp);
        return scalbln((length / speed) * factor_fraction, time_exp + factor_exp);
    }
    /* When the factor overflows, free-flow time is negligible beside the delay. */
    int density_exp, capacity_exp;
    double density = frexp(edge->live_density, &density_exp);
    double capacity = frexp(net->density_capacity, &capacity_exp);
    double ratio = density / capacity;
    double squared = ratio * ratio;
    long exponent = time_exp + 4L * ((long)density_exp - capacity_exp);
    return scalbln((length / speed) * 0.15 * squared * squared, exponent);
}

double ztn_edge_time(const ztn_net *net, const ztn_edge *edge)
{
    double time = edge->length_m / edge->speed_limit_mps;
    if (edge->live_density == 0.0 || isinf(time)) return time;
    double ratio = edge->live_density / net->density_capacity;
    double squared = ratio * ratio;
    double factor = 1.0 + 0.15 * squared * squared;
    if (isnormal(time) && isfinite(factor)) return time * factor;
    return scaled_edge_time(net, edge, factor);
}

double ztn_distance(const ztn_node *a, const ztn_node *b)
{
    return hypot(a->x - b->x, a->z - b->z);
}

static bool positive(double x)
{
    return isfinite(x) && x > 0.0;
}

static bool nonnegative(double x)
{
    return isfinite(x) && x >= 0.0;
}

static bool valid_edge(const ztn_net *net, struct ztn_index *index, size_t i)
{
    const ztn_edge *e = &net->edges[i];
    if (!positive(e->length_m) || !positive(e->speed_limit_mps) || !e->lane_count ||
        !nonnegative(e->live_density) || e->live_density > 1.0)
        return false;
    size_t from = ztn_node_index(net, e->from_node);
    size_t to = ztn_node_index(net, e->to_node);
    if (from == ZTN_NONE || to == ZTN_NONE) return false;
    double chord = ztn_distance(&net->nodes[from], &net->nodes[to]);
    if (chord > e->length_m)
        index->distance_scale = fmin(index->distance_scale, nextafter(e->length_m / chord, 0.0));
    if (!isnormal(e->length_m / e->speed_limit_mps)) index->distance_scale = 0.0;
    index->max_speed = fmax(index->max_speed, e->speed_limit_mps);
    return true;
}

static bool valid_turn(const ztn_net *net, const ztn_turn *t)
{
    if (!nonnegative(t->turn_penalty_s)) return false;
    size_t in = edge_index(net, t->in_edge), out = edge_index(net, t->out_edge);
    return in != ZTN_NONE && out != ZTN_NONE && net->edges[in].to_node == net->edges[out].from_node;
}

static bool valid_storage(const ztn_net *net, ztn_scratch scratch, const ztn_route *route)
{
    const struct span storage[] = {
        {net, 1, sizeof(*net)}, {route, 1, sizeof(*route)},
        {net->nodes, net->node_count, sizeof(*net->nodes)},
        {net->edges, net->edge_count, sizeof(*net->edges)},
        {net->turns, net->turn_count, sizeof(*net->turns)},
        {scratch.nodes, scratch.node_capacity, sizeof(*scratch.nodes)},
        {scratch.edges, scratch.edge_capacity, sizeof(*scratch.edges)},
        {route->edge_ids, route->capacity, sizeof(*route->edge_ids)}
    };
    return disjoint(storage, sizeof(storage) / sizeof(storage[0]));
}

static bool valid_nodes(const ztn_net *net)
{
    for (size_t i = 0; i < net->node_count; ++i) {
        if (!isfinite(net->nodes[i].x) || !isfinite(net->nodes[i].z)) return false;
    }
    return true;
}

enum zcontract_err ztn_validate(const ztn_net *net, ztn_scratch scratch,
                               const ztn_route *route, struct ztn_index *index)
{
    if (!net || !route || !valid_storage(net, scratch, route) || !net->node_count ||
        !positive(net->density_capacity) || net->density_capacity > 1.0)
        return ZCONTRACT_INVALID_ARG;
    if (scratch.node_capacity < net->node_count || scratch.edge_capacity < net->edge_count)
        return ZCONTRACT_CAPACITY;
    if (!canonical_order(net) || !valid_nodes(net)) return ZCONTRACT_INVALID_ARG;
    *index = (struct ztn_index){.distance_scale = 1.0};
    for (size_t i = 0; i < net->edge_count; ++i)
        if (!valid_edge(net, index, i)) return ZCONTRACT_INVALID_ARG;
    for (size_t i = 0; i < net->turn_count; ++i)
        if (!valid_turn(net, &net->turns[i])) return ZCONTRACT_INVALID_ARG;
    return ZCONTRACT_OK;
}

static bool valid_lane_change(ztn_lane_change c)
{
    return c.current_lane < c.lane_count && c.target_lane < c.lane_count &&
           nonnegative(c.ego_speed_mps) && nonnegative(c.leader_speed_mps) &&
           nonnegative(c.follower_speed_mps) && nonnegative(c.front_gap_m) &&
           nonnegative(c.rear_gap_m) && nonnegative(c.min_gap_m) && nonnegative(c.headway_s);
}

enum zcontract_err ztn_can_change_lane(const ztn_lane_change *change, bool *allowed)
{
    if (!change || !allowed) return ZCONTRACT_INVALID_ARG;
    const struct span storage[] = {{change, 1, sizeof(*change)}, {allowed, 1, sizeof(*allowed)}};
    if (!disjoint(storage, sizeof(storage) / sizeof(storage[0]))) return ZCONTRACT_INVALID_ARG;
    ztn_lane_change c = *change;
    if (!valid_lane_change(c)) return ZCONTRACT_INVALID_ARG;
    uint32_t high = c.current_lane > c.target_lane ? c.current_lane : c.target_lane;
    uint32_t low = c.current_lane < c.target_lane ? c.current_lane : c.target_lane;
    double closing = fmax(0.0, c.follower_speed_mps - c.ego_speed_mps);
    *allowed = high - low == 1 &&
               c.front_gap_m >= c.min_gap_m + c.ego_speed_mps * c.headway_s &&
               c.rear_gap_m >= c.min_gap_m + closing * c.headway_s;
    return ZCONTRACT_OK;
}
