/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zroadnet/zroadnet.h"

#include <float.h>
#include <math.h>

static bool valid_mode(enum zroadnet_mode mode)
{
    return mode == ZROADNET_GENERAL || mode == ZROADNET_BUS_LANE_ACCESS;
}

static uint32_t turn_edge(const struct zroadnet_network *net, uint32_t in, uint32_t out)
{
    const struct zroadnet_lane *lane = &net->lanes[in];
    uint32_t target = 2u * (net->node_count + out);
    for (uint32_t e = lane->first_turn; e < lane->end_turn; ++e)
        if (net->graph[ZROADNET_GENERAL].edges[e].to == target)
            return e;
    return ZNAVGRAPH_NONE;
}

bool zroadnet_turn_allowed(const struct zroadnet_network *net, uint32_t in,
                            uint32_t out, enum zroadnet_mode mode)
{
    if (!net || in >= net->lane_count || out >= net->lane_count || !valid_mode(mode))
        return false;
    const struct znavgraph_edge *edges = net->graph[mode].edges;
    uint32_t edge = turn_edge(net, in, out);
    return edge != ZNAVGRAPH_NONE && !edges[edge].blocked
        && !edges[in].blocked && !edges[out].blocked;
}

enum zcontract_err zroadnet_set_turn(struct zroadnet_network *net, uint32_t in,
                                    uint32_t out, bool allowed)
{
    if (!net)
        return ZCONTRACT_INVALID_ARG;
    if (in >= net->lane_count || out >= net->lane_count)
        return ZCONTRACT_OUT_OF_RANGE;
    uint32_t edge = turn_edge(net, in, out);
    if (edge == ZNAVGRAPH_NONE)
        return ZCONTRACT_NOT_FOUND;
    for (size_t i = 0; i < 2; ++i)
        (void)znavgraph_set_edge_blocked(&net->graph[i], edge, !allowed);
    return ZCONTRACT_OK;
}

enum zcontract_err zroadnet_set_lane_cost(struct zroadnet_network *net, uint32_t lane,
                                         double speed_m_s, double delay_s)
{
    if (!net)
        return ZCONTRACT_INVALID_ARG;
    if (lane >= net->lane_count || !isfinite(speed_m_s) || speed_m_s <= 0
        || speed_m_s > ZTRF_MAX_SPEED || !isfinite(delay_s) || delay_s < 0)
        return ZCONTRACT_OUT_OF_RANGE;
    struct zroadnet_lane *l = &net->lanes[lane];
    double cost = l->length_mm / 1000.0 / speed_m_s + delay_s;
    if (!(cost <= DBL_MAX / (2.0 * ZROADNET_GRAPH_NODES)))
        return ZCONTRACT_OUT_OF_RANGE;
    l->speed_m_s = speed_m_s;
    l->delay_s = delay_s;
    for (size_t i = 0; i < 2; ++i) {
        struct znavgraph_graph *g = &net->graph[i];
        if (g->edges[lane].cost != cost) {
            g->edges[lane].cost = cost;
            ++g->generation;
        }
    }
    return ZCONTRACT_OK;
}

static void refresh_lane(struct zroadnet_network *net, uint32_t lane)
{
    const struct zroadnet_lane *l = &net->lanes[lane];
    bool closed = l->blocked || net->roads[l->road].blocked;
    (void)znavgraph_set_edge_blocked(&net->graph[ZROADNET_GENERAL], lane, closed || l->bus_only);
    (void)znavgraph_set_edge_blocked(&net->graph[ZROADNET_BUS_LANE_ACCESS], lane, closed);
}

enum zcontract_err zroadnet_set_lane_blocked(struct zroadnet_network *net, uint32_t lane,
                                            bool blocked)
{
    if (!net)
        return ZCONTRACT_INVALID_ARG;
    if (lane >= net->lane_count)
        return ZCONTRACT_OUT_OF_RANGE;
    net->lanes[lane].blocked = blocked;
    refresh_lane(net, lane);
    return ZCONTRACT_OK;
}

enum zcontract_err zroadnet_set_road_blocked(struct zroadnet_network *net, uint32_t road,
                                            bool blocked)
{
    if (!net)
        return ZCONTRACT_INVALID_ARG;
    if (road >= net->road_count)
        return ZCONTRACT_OUT_OF_RANGE;
    struct zroadnet_road *r = &net->roads[road];
    r->blocked = blocked;
    for (uint32_t i = r->first_lane; i < r->end_lane; ++i)
        refresh_lane(net, i);
    return ZCONTRACT_OK;
}

enum zcontract_err zroadnet_set_bus_only(struct zroadnet_network *net, uint32_t lane,
                                        bool bus_only)
{
    if (!net)
        return ZCONTRACT_INVALID_ARG;
    if (lane >= net->lane_count)
        return ZCONTRACT_OUT_OF_RANGE;
    net->lanes[lane].bus_only = bus_only;
    refresh_lane(net, lane);
    return ZCONTRACT_OK;
}

static bool is_lane_exit(const struct zroadnet_network *net, uint32_t vertex)
{
    return vertex >= 2u * net->node_count && vertex % 2u != 0;
}

static enum zcontract_err export_route(const struct zroadnet_network *net,
                                        const struct znavgraph_path *path,
                                        struct zroadnet_route *route)
{
    size_t count = 0;
    for (size_t i = 0; i < path->node_count; ++i)
        count += is_lane_exit(net, path->nodes[i]);
    if (count > route->capacity)
        return ZCONTRACT_CAPACITY;
    size_t index = 0;
    for (size_t i = 0; i < path->node_count; ++i)
        if (is_lane_exit(net, path->nodes[i]))
            route->lanes[index++] = path->nodes[i] / 2u - net->node_count;
    route->count = count;
    route->travel_s = path->cost;
    route->generation = path->generation;
    return ZCONTRACT_OK;
}

enum zcontract_err zroadnet_find_route(const struct zroadnet_network *net, uint32_t from,
                                      uint32_t to, enum zroadnet_mode mode,
                                      struct zroadnet_route_work *work,
                                      struct zroadnet_route *route)
{
    if (!net || !work || !route || !route->lanes)
        return ZCONTRACT_INVALID_ARG;
    if (from >= net->node_count || to >= net->node_count || !valid_mode(mode))
        return ZCONTRACT_OUT_OF_RANGE;
    const struct znavgraph_graph *g = &net->graph[mode];
    if (from == to) {
        route->count = 0;
        route->travel_s = 0;
        route->generation = g->generation;
        return ZCONTRACT_OK;
    }
    struct znavgraph_workspace scratch = {
        .nodes = work->nodes, .node_capacity = ZROADNET_GRAPH_NODES, .heap = work->heap,
        .adjacency = work->adjacency, .edge_capacity = ZROADNET_GRAPH_EDGES,
    };
    struct znavgraph_path path = {.nodes = work->path, .node_capacity = ZROADNET_GRAPH_NODES};
    enum znavgraph_status result = znavgraph_find_path(g, 2u * from, 2u * to + 1u,
                                                       &scratch, &path);
    if (result == ZNAVGRAPH_UNREACHABLE)
        return ZCONTRACT_NOT_FOUND;
    if (result != ZNAVGRAPH_OK)
        return ZCONTRACT_CORRUPT;
    return export_route(net, &path, route);
}
