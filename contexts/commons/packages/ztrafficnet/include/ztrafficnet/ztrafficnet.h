/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZTRAFFICNET_H
#define ZTRAFFICNET_H

#include <zcontract/zcontract.h>

enum ztn_vehicle_class {
    ZTN_CAR = 1u << 0,
    ZTN_BUS = 1u << 1,
    ZTN_TRUCK = 1u << 2,
    ZTN_EMERGENCY = 1u << 3
};

typedef struct ztn_node {
    uint32_t node_id;
    double x, z;
} ztn_node;

typedef struct ztn_edge {
    uint32_t edge_id, from_node, to_node;
    double length_m, speed_limit_mps;
    uint32_t lane_count, vehicle_class_mask;
    bool one_way, closed_flag;
    double live_density;
} ztn_edge;

typedef struct ztn_turn {
    uint32_t in_edge, out_edge, allowed_mask;
    double turn_penalty_s;
} ztn_turn;

typedef struct ztn_net {
    const ztn_node *nodes;
    size_t node_count;
    const ztn_edge *edges;
    size_t edge_count;
    const ztn_turn *turns;
    size_t turn_count;
    double density_capacity; /* normalized density at capacity, in (0, 1] */
} ztn_net;

/* Workspace fields are private to the search. */
typedef struct ztn_node_work {
    size_t first_edge;
    double estimate;
} ztn_node_work;

typedef struct ztn_edge_work {
    size_t next_edge, to, predecessor, heap_index, heap_edge;
    double time, elapsed, score;
    bool reached;
} ztn_edge_work;

typedef struct ztn_scratch {
    ztn_node_work *nodes;
    size_t node_capacity;
    ztn_edge_work *edges;
    size_t edge_capacity;
} ztn_scratch;

typedef struct ztn_route {
    uint32_t *edge_ids;
    size_t capacity;
    size_t count;
    double travel_time_s;
} ztn_route;

/*
 * Edges always run from from_node to to_node. Supply an explicit reverse edge
 * for travel in both directions. Turn pairs absent from the table are allowed
 * with zero penalty. Select one vehicle-class bit per query.
 * Supply nodes and edges in strictly increasing ID order and turns in
 * strictly increasing (incoming edge ID, outgoing edge ID) order.
 *
 * Scratch needs one entry per node and edge and may change during search.
 * The graph, workspace and output objects and arrays must occupy disjoint
 * storage. An empty array may have a null pointer. An error leaves the route
 * and its edge array untouched. The route may revisit a node.
 */
enum zcontract_err ztn_find_route(const ztn_net *net, uint32_t start_node,
                                 uint32_t goal_node, uint32_t vehicle_class,
                                 ztn_scratch scratch, ztn_route *route);

typedef struct ztn_lane_change {
    uint32_t lane_count, current_lane, target_lane; /* zero-based lanes */
    double ego_speed_mps;
    double front_gap_m, leader_speed_mps;
    double rear_gap_m, follower_speed_mps;
    double min_gap_m, headway_s;
} ztn_lane_change;

/* Use finite nonnegative speeds, gaps and thresholds.
 * A valid request between nonadjacent lanes returns ZCONTRACT_OK and sets *allowed to false.
 */
enum zcontract_err ztn_can_change_lane(const ztn_lane_change *change, bool *allowed);

#endif
