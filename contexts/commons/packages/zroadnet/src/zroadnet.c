/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zroadnet/zroadnet.h"

#include <string.h>

static bool road_valid(const struct zcity_plan *city, const struct zcity_road_edge *road)
{
    if (road->from >= city->node_count || road->to >= city->node_count
        || !road->length_mm || !road->speed_m_s || road->speed_m_s > ZTRF_MAX_SPEED
        || !road->lanes || road->lanes > 3 || road->bidirectional > 1)
        return false;
    struct zcity_road_node a = city->nodes[road->from], b = city->nodes[road->to];
    return (a.x == b.x) != (a.z == b.z);
}

static enum zcontract_err validate_city(const struct zcity_plan *city)
{
    if (!city->node_count || city->node_count > ZCITY_MAX_NODES
        || city->node_count > city->node_cap || city->edge_count > ZCITY_MAX_EDGES
        || city->edge_count > city->edge_cap)
        return ZCONTRACT_OUT_OF_RANGE;

    uint32_t arriving[ZCITY_MAX_NODES] = {0}, leaving[ZCITY_MAX_NODES] = {0};
    uint64_t edges = 0;
    for (uint32_t i = 0; i < city->edge_count; ++i) {
        const struct zcity_road_edge *road = &city->edges[i];
        if (!road_valid(city, road))
            return ZCONTRACT_OUT_OF_RANGE;
        leaving[road->from] += road->lanes;
        arriving[road->to] += road->lanes;
        leaving[road->to] += road->bidirectional * road->lanes;
        arriving[road->from] += road->bidirectional * road->lanes;
        edges += 3u * (1u + road->bidirectional) * road->lanes;
    }
    /* Reserve space for all candidate connectors, including excluded U-turns. */
    for (uint32_t i = 0; i < city->node_count; ++i)
        edges += (uint64_t)arriving[i] * leaving[i];
    return edges <= ZROADNET_GRAPH_EDGES ? ZCONTRACT_OK : ZCONTRACT_CAPACITY;
}

static void append_direction(struct zroadnet_network *net, const struct zcity_road_edge *road,
                             uint32_t road_id, uint32_t from, uint32_t to)
{
    struct zcity_road_node a = net->nodes[from], b = net->nodes[to];
    struct zroadnet_lane lane = {
        .from = from, .to = to, .road = road_id, .length_mm = road->length_mm,
        .axis = a.x == b.x ? ZTRF_NS : ZTRF_EW, .speed_m_s = road->speed_m_s,
        .reverse_heading = a.x > b.x || a.z > b.z,
    };
    for (uint32_t i = 0; i < road->lanes; ++i)
        net->lanes[net->lane_count++] = lane;
}

static void build_lanes(struct zroadnet_network *net, const struct zcity_plan *city)
{
    for (uint32_t i = 0; i < net->road_count; ++i) {
        const struct zcity_road_edge *road = &city->edges[i];
        uint32_t first = net->lane_count;
        append_direction(net, road, i, road->from, road->to);
        if (road->bidirectional)
            append_direction(net, road, i, road->to, road->from);
        net->roads[i] = (struct zroadnet_road){.first_lane = first, .end_lane = net->lane_count};
    }
}

static uint32_t lane_entry(const struct zroadnet_network *net, uint32_t lane)
{
    return 2u * (net->node_count + lane);
}

static void add_lane_edges(struct zroadnet_network *net)
{
    struct znavgraph_graph *g = &net->graph[ZROADNET_GENERAL];
    for (uint32_t i = 0; i < net->lane_count; ++i) {
        const struct zroadnet_lane *lane = &net->lanes[i];
        uint32_t entry = lane_entry(net, i);
        (void)znavgraph_add_edge(g, entry, entry + 1u, lane->length_mm / 1000.0 / lane->speed_m_s,
                                NULL);
    }
    for (uint32_t i = 0; i < net->lane_count; ++i) {
        const struct zroadnet_lane *lane = &net->lanes[i];
        uint32_t entry = lane_entry(net, i);
        (void)znavgraph_add_edge(g, 2u * lane->from, entry, 0.000001, NULL);
        (void)znavgraph_add_edge(g, entry + 1u, 2u * lane->to + 1u, 0.000001, NULL);
    }
}

static void add_turn_edges(struct zroadnet_network *net)
{
    uint32_t first[ZCITY_MAX_NODES], next[ZROADNET_MAX_LANES];
    struct znavgraph_graph *g = &net->graph[ZROADNET_GENERAL];
    for (uint32_t i = 0; i < net->node_count; ++i)
        first[i] = ZNAVGRAPH_NONE;
    for (uint32_t i = net->lane_count; i > 0; --i) {
        uint32_t from = net->lanes[i - 1].from;
        next[i - 1] = first[from];
        first[from] = i - 1;
    }
    for (uint32_t i = 0; i < net->lane_count; ++i) {
        struct zroadnet_lane *in = &net->lanes[i];
        in->first_turn = (uint32_t)g->edge_count;
        for (uint32_t out = first[in->to]; out != ZNAVGRAPH_NONE; out = next[out]) {
            enum zroadnet_turn kind;
            if (zroadnet_turn_kind(net, i, out, &kind) == ZCONTRACT_OK)
                (void)znavgraph_add_edge(g, lane_entry(net, i) + 1u, lane_entry(net, out),
                                        0.000001, NULL);
        }
        in->end_turn = (uint32_t)g->edge_count;
    }
}

enum zcontract_err zroadnet_init(struct zroadnet_network *net, const struct zcity_plan *city)
{
    if (!net || !city || !city->nodes || !city->edges)
        return ZCONTRACT_INVALID_ARG;
    enum zcontract_err status = validate_city(city);
    if (status != ZCONTRACT_OK)
        return status;

    net->node_count = city->node_count;
    net->road_count = city->edge_count;
    net->lane_count = 0;
    memcpy(net->nodes, city->nodes, net->node_count * sizeof *net->nodes);
    build_lanes(net, city);
    struct znavgraph_graph *g = &net->graph[ZROADNET_GENERAL];
    (void)znavgraph_graph_init(g, net->graph_nodes, ZROADNET_GRAPH_NODES,
                              net->graph_edges[ZROADNET_GENERAL], ZROADNET_GRAPH_EDGES, 1);
    /* Identical coordinates yield a zero heuristic for time-weighted Dijkstra. */
    for (uint32_t i = 0; i < 2u * (net->node_count + net->lane_count); ++i)
        (void)znavgraph_add_node(g, (struct znavgraph_point){0}, 0, NULL);
    add_lane_edges(net);
    add_turn_edges(net);
    net->graph[ZROADNET_BUS_LANE_ACCESS] = *g;
    net->graph[ZROADNET_BUS_LANE_ACCESS].edges = net->graph_edges[ZROADNET_BUS_LANE_ACCESS];
    memcpy(net->graph[ZROADNET_BUS_LANE_ACCESS].edges, g->edges, g->edge_count * sizeof *g->edges);
    return ZCONTRACT_OK;
}

enum zcontract_err zroadnet_turn_kind(const struct zroadnet_network *net,
                                     uint32_t in, uint32_t out, enum zroadnet_turn *kind)
{
    if (!net || !kind)
        return ZCONTRACT_INVALID_ARG;
    if (in >= net->lane_count || out >= net->lane_count)
        return ZCONTRACT_OUT_OF_RANGE;
    const struct zroadnet_lane *a = &net->lanes[in], *b = &net->lanes[out];
    if (a->to != b->from)
        return ZCONTRACT_NOT_FOUND;
    if (a->axis == b->axis) {
        if (a->reverse_heading != b->reverse_heading)
            return ZCONTRACT_DENIED;
        *kind = ZROADNET_STRAIGHT;
    } else {
        bool right = (a->axis == ZTRF_EW) == (a->reverse_heading == b->reverse_heading);
        *kind = right ? ZROADNET_RIGHT : ZROADNET_LEFT;
    }
    return ZCONTRACT_OK;
}
