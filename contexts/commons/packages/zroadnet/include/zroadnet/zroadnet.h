/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZROADNET_H
#define ZROADNET_H

#include <zcity/zcity.h>
#include <zcontract/zcontract.h>
#include <znavgraph/znavgraph.h>
#include <ztraffic/ztraffic.h>

enum {
    ZROADNET_MAX_LANES = ZCITY_MAX_EDGES * 6,
    ZROADNET_GRAPH_NODES = 2 * (ZCITY_MAX_NODES + ZROADNET_MAX_LANES),
    ZROADNET_GRAPH_EDGES = 65536,
    ZROADNET_MAX_STALLS = 256,
    ZROADNET_TRANSIT_MAX_LINES = 16,
    ZROADNET_TRANSIT_MAX_STOPS = 32
};

enum zroadnet_mode { ZROADNET_GENERAL, ZROADNET_BUS_LANE_ACCESS };
enum zroadnet_turn { ZROADNET_LEFT, ZROADNET_STRAIGHT, ZROADNET_RIGHT };

/* Caller-owned records. Initialize through the API and keep each initialized
 * object at a stable address. Treat its fields as read-only. Use separate
 * objects for state, scratch and output. Calls require external serialization. */
struct zroadnet_lane {
    uint32_t from, to, road, length_mm;
    enum ztrf_axis axis;
    double speed_m_s, delay_s;
    uint32_t first_turn, end_turn;
    bool reverse_heading, blocked, bus_only;
};

struct zroadnet_road {
    uint32_t first_lane, end_lane;
    bool blocked;
};

struct zroadnet_network {
    uint32_t node_count, road_count, lane_count;
    struct zcity_road_node nodes[ZCITY_MAX_NODES];
    struct zroadnet_road roads[ZCITY_MAX_EDGES];
    struct zroadnet_lane lanes[ZROADNET_MAX_LANES];
    struct znavgraph_graph graph[2];
    struct znavgraph_node graph_nodes[ZROADNET_GRAPH_NODES];
    struct znavgraph_edge graph_edges[2][ZROADNET_GRAPH_EDGES];
};

struct zroadnet_route_work {
    struct znavgraph_search_node nodes[ZROADNET_GRAPH_NODES];
    uint32_t heap[ZROADNET_GRAPH_NODES], path[ZROADNET_GRAPH_NODES];
    uint32_t adjacency[ZROADNET_GRAPH_EDGES];
};

struct zroadnet_route {
    uint32_t *lanes;
    size_t capacity, count;
    double travel_s;
    uint64_t generation;
};

/* Build from orthogonal streets. The lane count on a street is per direction.
 * IDs start at zero in input road order, forward lanes before reverse lanes. */
enum zcontract_err zroadnet_init(struct zroadnet_network *net, const struct zcity_plan *city);
enum zcontract_err zroadnet_turn_kind(const struct zroadnet_network *net,
                                     uint32_t in, uint32_t out, enum zroadnet_turn *kind);
bool zroadnet_turn_allowed(const struct zroadnet_network *net, uint32_t in,
                            uint32_t out, enum zroadnet_mode mode);
enum zcontract_err zroadnet_set_turn(struct zroadnet_network *net, uint32_t in,
                                    uint32_t out, bool allowed);
/* Speed is metres per second, in (0, ZTRF_MAX_SPEED]. Delay is nonnegative
 * seconds. Each cost is bounded so a complete route can sum its lane costs. */
enum zcontract_err zroadnet_set_lane_cost(struct zroadnet_network *net, uint32_t lane,
                                         double speed_m_s, double delay_s);
enum zcontract_err zroadnet_set_lane_blocked(struct zroadnet_network *net, uint32_t lane,
                                            bool blocked);
enum zcontract_err zroadnet_set_road_blocked(struct zroadnet_network *net, uint32_t road,
                                            bool blocked);
enum zcontract_err zroadnet_set_bus_only(struct zroadnet_network *net, uint32_t lane,
                                        bool bus_only);
/* Results list lane IDs in driving order. Equal endpoints return zero lanes.
 * An error leaves the result untouched. The generation is for the given mode. */
enum zcontract_err zroadnet_find_route(const struct zroadnet_network *net, uint32_t from,
                                      uint32_t to, enum zroadnet_mode mode,
                                      struct zroadnet_route_work *work,
                                      struct zroadnet_route *route);

enum zroadnet_phase {
    ZROADNET_NS_GREEN, ZROADNET_NS_YELLOW, ZROADNET_ALL_RED,
    ZROADNET_EW_GREEN, ZROADNET_EW_YELLOW, ZROADNET_PED_WALK
};

struct zroadnet_signal_cfg { struct ztrf_signal_cfg vehicle; double walk_s; };
struct zroadnet_signal {
    struct ztrf_signal vehicle;
    struct ztrf_zone zone;
    double walk_s, walk_elapsed;
    bool walking, post_walk;
    uint32_t node;
    const struct zroadnet_network *network;
    zcontract_handle occupant;
};

/* One controller per intersection. All turns use a single conflict zone. */
enum zcontract_err zroadnet_signal_init(struct zroadnet_signal *signal,
                                        const struct zroadnet_signal_cfg *cfg,
                                        const struct zroadnet_network *net, uint32_t node);
enum zcontract_err zroadnet_signal_step(struct zroadnet_signal *signal, double dt);
enum zcontract_err zroadnet_signal_phase(const struct zroadnet_signal *signal,
                                         enum zroadnet_phase *phase);
enum zcontract_err zroadnet_signal_light(const struct zroadnet_signal *signal,
                                         enum ztrf_axis axis, enum ztrf_light *light);
enum zcontract_err zroadnet_signal_enter(const struct zroadnet_network *net,
                                         struct zroadnet_signal *signal, uint32_t node,
                                         uint32_t in, uint32_t out, enum zroadnet_mode mode,
                                         zcontract_handle vehicle);
enum zcontract_err zroadnet_signal_leave(struct zroadnet_signal *signal, zcontract_handle vehicle);

enum zroadnet_stall_kind { ZROADNET_CURBSIDE, ZROADNET_LOT };
enum zroadnet_stall_state { ZROADNET_VACANT, ZROADNET_RESERVED, ZROADNET_PARKED };
struct zroadnet_stall {
    uint32_t road, offset_mm;
    enum zroadnet_stall_kind kind;
    enum zroadnet_stall_state state;
    zcontract_handle vehicle;
};

struct zroadnet_parking {
    const struct zroadnet_network *network;
    uint32_t count;
    struct zroadnet_stall stalls[ZROADNET_MAX_STALLS];
};

/* Stall offsets are measured along the input road in its forward direction.
 * Nearest uses geometric distance from a city node, with ties by stall ID. */
enum zcontract_err zroadnet_parking_init(struct zroadnet_parking *parking,
                                         const struct zroadnet_network *net);
enum zcontract_err zroadnet_stall_add(struct zroadnet_parking *parking, uint32_t road,
                                      uint32_t offset_mm, enum zroadnet_stall_kind kind,
                                      uint32_t *stall);
enum zcontract_err zroadnet_stall_nearest(const struct zroadnet_parking *parking, uint32_t node,
                                          uint32_t *stall);
enum zcontract_err zroadnet_stall_reserve(struct zroadnet_parking *parking, uint32_t stall,
                                          zcontract_handle vehicle);
enum zcontract_err zroadnet_stall_park(struct zroadnet_parking *parking, uint32_t stall,
                                       zcontract_handle vehicle);
enum zcontract_err zroadnet_stall_release(struct zroadnet_parking *parking, uint32_t stall,
                                          zcontract_handle vehicle);

enum zroadnet_transit_kind { ZROADNET_BUS, ZROADNET_TRAM };
/* One vehicle per line. travel_s[i] leads from stops[i] to the next stop,
 * wrapping at stop_count. Departures are offsets from the start of a loop
 * and must allow for arrival and minimum dwell. Period includes any hold
 * at the first stop after returning. A step at a departure begins travel. */
struct zroadnet_line_cfg {
    uint32_t stop_count, capacity;
    enum zroadnet_transit_kind kind;
    uint32_t stops[ZROADNET_TRANSIT_MAX_STOPS];
    double travel_s[ZROADNET_TRANSIT_MAX_STOPS], dwell_s[ZROADNET_TRANSIT_MAX_STOPS];
    double departure_s[ZROADNET_TRANSIT_MAX_STOPS], period_s;
};

struct zroadnet_line {
    struct zroadnet_line_cfg cfg;
    uint32_t stop, onboard;
    bool moving;
    double elapsed_s;
    uint64_t loops;
};

struct zroadnet_transit {
    uint32_t node_count, line_count;
    struct zroadnet_line lines[ZROADNET_TRANSIT_MAX_LINES];
};

enum zcontract_err zroadnet_transit_init(struct zroadnet_transit *transit, uint32_t node_count);
enum zcontract_err zroadnet_transit_add(struct zroadnet_transit *transit,
                                       const struct zroadnet_line_cfg *cfg, uint32_t *line);
enum zcontract_err zroadnet_transit_step(struct zroadnet_transit *transit, uint32_t line, double dt);
enum zcontract_err zroadnet_transit_exchange(struct zroadnet_transit *transit, uint32_t line,
                                            uint32_t alight, uint32_t board);

#endif
