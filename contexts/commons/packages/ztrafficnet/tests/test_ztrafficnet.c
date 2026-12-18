/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "ztrafficnet/ztrafficnet.h"
#undef NDEBUG
#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

enum { NODE_COUNT = 16, EDGE_COUNT = 49 };
enum { ALL_CLASSES = ZTN_CAR | ZTN_BUS | ZTN_TRUCK | ZTN_EMERGENCY };

struct city {
    ztn_node nodes[NODE_COUNT];
    ztn_edge edges[EDGE_COUNT];
    ztn_turn turns[2];
    ztn_net net;
    ztn_node_work node_work[NODE_COUNT];
    ztn_edge_work edge_work[EDGE_COUNT];
    ztn_scratch scratch;
    uint32_t ids[EDGE_COUNT];
    ztn_route route;
};

static void hash_u64(uint64_t *digest, uint64_t value)
{
    for (unsigned i = 0; i < 8; ++i) {
        *digest = (*digest ^ (uint8_t)value) * UINT64_C(1099511628211);
        value >>= 8;
    }
}

static void hash_route(uint64_t *digest, const ztn_route *route)
{
    hash_u64(digest, route->count);
    for (size_t i = 0; i < route->count; ++i) hash_u64(digest, route->edge_ids[i]);
    hash_u64(digest, (uint64_t)(route->travel_time_s * 1000.0 + 0.5));
}

static uint32_t street_id(uint32_t from, uint32_t to)
{
    return 100 + 16 * from + to;
}

static void add_street(struct city *c, size_t *count, uint32_t from, uint32_t to)
{
    static const double cross_street_speeds[] = {8.0, 20.0, 12.5, 8.0};
    bool cross_street = from / 4 == to / 4;
    double speed = cross_street ? cross_street_speeds[from / 4] : 12.5;
    c->edges[(*count)++] = (ztn_edge){
        street_id(from, to), from, to, 100.0, speed, speed == 20.0 ? 3 : 1,
        ALL_CLASSES, false, false, 0.0
    };
}

static void grid(struct city *c)
{
    size_t count = 0;
    for (uint32_t n = 0; n < NODE_COUNT; ++n) {
        c->nodes[n] = (ztn_node){n, (n % 4) * 100.0, (n / 4) * 100.0};
        if (n >= 4) add_street(c, &count, n, n - 4);
        if (n % 4 != 0) add_street(c, &count, n, n - 1);
        if (n % 4 != 3) add_street(c, &count, n, n + 1);
        if (n < 12) add_street(c, &count, n, n + 4);
    }
    c->edges[count++] = (ztn_edge){900, 4, 7, 300.0, 30.0, 1, ZTN_BUS, true, false, 0.0};
    assert(count == EDGE_COUNT);
    c->turns[0] = (ztn_turn){street_id(4, 5), street_id(5, 1), 0, 0.0};
    c->net = (ztn_net){c->nodes, NODE_COUNT, c->edges, EDGE_COUNT, c->turns, 1, 0.5};
    c->scratch = (ztn_scratch){c->node_work, NODE_COUNT, c->edge_work, EDGE_COUNT};
    c->route = (ztn_route){.edge_ids = c->ids, .capacity = EDGE_COUNT};
}

static ztn_edge *street(struct city *c, uint32_t from, uint32_t to)
{
    for (size_t i = 0; i < EDGE_COUNT; ++i)
        if (c->edges[i].edge_id == street_id(from, to)) return &c->edges[i];
    assert(false);
    return nullptr;
}

static void check_route(struct city *c, uint32_t start, uint32_t goal, uint32_t vehicle_class,
                        const uint32_t *ids, size_t count, double seconds, uint64_t *digest)
{
    assert(ztn_find_route(&c->net, start, goal, vehicle_class, c->scratch, &c->route) == ZCONTRACT_OK);
    assert(c->route.count == count);
    assert(memcmp(c->ids, ids, count * sizeof(*ids)) == 0);
    assert(fabs(c->route.travel_time_s - seconds) < 1.0e-12);
    for (size_t i = 1; i < count; ++i)
        assert(c->ids[i - 1] != c->turns[0].in_edge || c->ids[i] != c->turns[0].out_edge);
    hash_route(digest, &c->route);
}

static void downtown(uint64_t *digest)
{
    struct city c = {};
    grid(&c);
    const uint32_t central[] = {street_id(4, 5), street_id(5, 6), street_id(6, 7)};
    const uint32_t side[] = {
        street_id(4, 8), street_id(8, 9), street_id(9, 10), street_id(10, 11), street_id(11, 7)
    };
    const uint32_t bus[] = {900};
    const uint32_t left_turn_detour[] = {street_id(4, 0), street_id(0, 1)};
    check_route(&c, 4, 7, ZTN_CAR, central, 3, 15.0, digest);
    check_route(&c, 4, 7, ZTN_BUS, bus, 1, 10.0, digest);
    check_route(&c, 4, 1, ZTN_CAR, left_turn_detour, 2, 20.5, digest);
    for (uint32_t n = 4; n < 7; ++n) street(&c, n, n + 1)->live_density = 1.0;
    check_route(&c, 4, 7, ZTN_CAR, side, 5, 40.0, digest);
    double side_time = c.route.travel_time_s;
    street(&c, 9, 10)->closed_flag = true;
    check_route(&c, 4, 7, ZTN_CAR, central, 3, 51.0, digest);
    assert(side_time < c.route.travel_time_s);
    for (uint32_t n = 1; n < NODE_COUNT; n += 4) street(&c, n, n + 1)->closed_flag = true;
    unsigned char previous[sizeof(c.route)];
    uint32_t ids[EDGE_COUNT];
    memcpy(previous, &c.route, sizeof(previous));
    memcpy(ids, c.ids, sizeof(ids));
    assert(ztn_find_route(&c.net, 4, 7, ZTN_CAR, c.scratch, &c.route) == ZCONTRACT_NOT_FOUND);
    assert(memcmp(previous, &c.route, sizeof(previous)) == 0);
    assert(memcmp(ids, c.ids, sizeof(ids)) == 0);
    hash_u64(digest, ZCONTRACT_NOT_FOUND);
    check_route(&c, 4, 7, ZTN_BUS, bus, 1, 10.0, digest);
}

static void lane_gaps(uint64_t *digest)
{
    ztn_lane_change c = {3, 0, 1, 10.0, 12.0, 8.0, 7.0, 15.0, 2.0, 1.0};
    bool allowed = false;
    assert(ztn_can_change_lane(&c, &allowed) == ZCONTRACT_OK && allowed);
    hash_u64(digest, allowed);
    c.follower_speed_mps = 20.0;
    assert(ztn_can_change_lane(&c, &allowed) == ZCONTRACT_OK && !allowed);
    hash_u64(digest, allowed);
    c.follower_speed_mps = 0.0;
    c.target_lane = 2;
    assert(ztn_can_change_lane(&c, &allowed) == ZCONTRACT_OK && !allowed);
    c.target_lane = 1;
    c.front_gap_m = 11.0;
    assert(ztn_can_change_lane(&c, &allowed) == ZCONTRACT_OK && !allowed);
    c.front_gap_m = 12.0;
    c.leader_speed_mps = INFINITY;
    allowed = true;
    assert(ztn_can_change_lane(&c, &allowed) == ZCONTRACT_INVALID_ARG && allowed);
    assert(ztn_can_change_lane(nullptr, &allowed) == ZCONTRACT_INVALID_ARG && allowed);
}

enum fault {
    NULL_NET, NULL_ROUTE, NULL_NODES, NAN_COORD, INF_LENGTH, BAD_SPEED, NAN_DENSITY,
    NO_LANES, DUP_NODE, DUP_EDGE, UNKNOWN_EDGE_NODE, UNKNOWN_TURN_EDGE,
    SHORT_ROUTE, SHORT_SCRATCH, ALIAS_ROUTE, ALIAS_SCRATCH, UNKNOWN_START
};

static void corrupt_network(struct city *c, enum fault fault)
{
    switch (fault) {
    case NULL_NODES: c->net.nodes = nullptr; break;
    case NAN_COORD: c->nodes[0].x = NAN; break;
    case INF_LENGTH: c->edges[0].length_m = INFINITY; break;
    case BAD_SPEED: c->edges[0].speed_limit_mps = 0.0; break;
    case NAN_DENSITY: c->edges[0].live_density = NAN; break;
    case NO_LANES: c->edges[0].lane_count = 0; break;
    case DUP_NODE: c->nodes[1].node_id = c->nodes[0].node_id; break;
    case DUP_EDGE: c->edges[0].edge_id = c->edges[1].edge_id; break;
    case UNKNOWN_EDGE_NODE: c->edges[0].to_node = UINT32_MAX; break;
    case UNKNOWN_TURN_EDGE: c->turns[0].out_edge = UINT32_MAX; break;
    case SHORT_ROUTE: c->route.capacity = 1; break;
    case SHORT_SCRATCH: --c->scratch.edge_capacity; break;
    case ALIAS_ROUTE: c->route.edge_ids = &c->edges[0].edge_id; break;
    case ALIAS_SCRATCH: c->scratch.nodes = (void *)c->edge_work; break;
    default: break;
    }
}

static void fail_closed(uint64_t *digest)
{
    const struct { enum fault fault; enum zcontract_err status; } cases[] = {
        {NULL_NET, ZCONTRACT_INVALID_ARG}, {NULL_ROUTE, ZCONTRACT_INVALID_ARG},
        {NULL_NODES, ZCONTRACT_INVALID_ARG}, {NAN_COORD, ZCONTRACT_INVALID_ARG},
        {INF_LENGTH, ZCONTRACT_INVALID_ARG}, {BAD_SPEED, ZCONTRACT_INVALID_ARG},
        {NAN_DENSITY, ZCONTRACT_INVALID_ARG}, {NO_LANES, ZCONTRACT_INVALID_ARG},
        {DUP_NODE, ZCONTRACT_INVALID_ARG}, {DUP_EDGE, ZCONTRACT_INVALID_ARG},
        {UNKNOWN_EDGE_NODE, ZCONTRACT_INVALID_ARG}, {UNKNOWN_TURN_EDGE, ZCONTRACT_INVALID_ARG},
        {SHORT_ROUTE, ZCONTRACT_CAPACITY}, {SHORT_SCRATCH, ZCONTRACT_CAPACITY},
        {ALIAS_ROUTE, ZCONTRACT_INVALID_ARG}, {ALIAS_SCRATCH, ZCONTRACT_INVALID_ARG},
        {UNKNOWN_START, ZCONTRACT_INVALID_ARG}
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        struct city c = {};
        grid(&c);
        memset(c.ids, 0xa5, sizeof(c.ids));
        c.route.count = 29;
        c.route.travel_time_s = -1.0;
        enum fault fault = cases[i].fault;
        corrupt_network(&c, fault);
        unsigned char before[sizeof(c)];
        memcpy(before, &c, sizeof(c));
        const ztn_net *net = fault == NULL_NET ? nullptr : &c.net;
        ztn_route *route = fault == NULL_ROUTE ? nullptr : &c.route;
        uint32_t start = fault == UNKNOWN_START ? UINT32_MAX : 4;
        enum zcontract_err err = ztn_find_route(net, start, 7, ZTN_CAR, c.scratch, route);
        assert(err == cases[i].status);
        if (fault == SHORT_ROUTE) {
            assert(memcmp(before + offsetof(struct city, ids), c.ids, sizeof(c.ids)) == 0);
            assert(memcmp(before + offsetof(struct city, route), &c.route, sizeof(c.route)) == 0);
        } else {
            assert(memcmp(before, &c, sizeof(c)) == 0);
        }
        hash_u64(digest, err);
    }
}

/* The short edge lengths deliberately differ from the drawing's geometry. */
static void approach_and_ties(uint64_t *digest)
{
    const ztn_node nodes[] = {{6, 0, 900}, {7, 1800, 0}, {8, 900, 0}, {9, 0, 0}};
    const ztn_edge edges[] = {
        {1, 9, 6, 1, 1, 1, ZTN_CAR, true, false, 0},
        {2, 9, 8, 1, 1, 1, ZTN_CAR, true, false, 0},
        {3, 6, 8, 1, 1, 1, ZTN_CAR, true, false, 0},
        {4, 8, 7, 1, 1, 1, ZTN_CAR, true, false, 0},
        {5, 9, 7, 5, 1, 1, ZTN_CAR, true, false, 0}
    };
    ztn_turn turns[] = {{2, 4, 0, 0}, {3, 4, ZTN_CAR, 0.5}};
    const ztn_net net = {nodes, 4, edges, 5, turns, 2, 1.0};
    ztn_node_work node_work[4];
    ztn_edge_work edge_work[5];
    uint32_t ids[5];
    ztn_route route = {.edge_ids = ids, .capacity = 5};
    ztn_scratch scratch = {node_work, 4, edge_work, 5};
    assert(ztn_find_route(&net, 9, 7, ZTN_CAR, scratch, &route) == ZCONTRACT_OK);
    const uint32_t path[] = {1, 3, 4};
    assert(route.count == 3 && memcmp(ids, path, sizeof(path)) == 0 && route.travel_time_s == 3.5);
    hash_route(digest, &route);

    turns[0].allowed_mask = ZTN_CAR;
    turns[0].turn_penalty_s = 1.5;
    for (unsigned query = 0; query < 2; ++query) {
        assert(ztn_find_route(&net, 9, 7, ZTN_CAR, scratch, &route) == ZCONTRACT_OK);
        assert(route.count == 2 && ids[0] == 2 && ids[1] == 4 && route.travel_time_s == 3.5);
        hash_route(digest, &route);
    }
    assert(ztn_find_route(&net, 7, 9, ZTN_CAR, scratch, &route) == ZCONTRACT_NOT_FOUND);
    assert(ztn_find_route(&net, 7, 7, ZTN_CAR, scratch, &route) == ZCONTRACT_OK);
    assert(route.count == 0 && route.travel_time_s == 0.0);
}

static void travel_time_range(void)
{
    const ztn_node nodes[] = {{0, 0, 0}, {1, 1, 0}};
    ztn_edge edge = {1, 0, 1, 1.0e-300, 1.0, 1, ZTN_CAR, true, false, 1.0};
    ztn_net net = {nodes, 2, &edge, 1, nullptr, 0, 1.0e-100};
    ztn_node_work node_work[2];
    ztn_edge_work edge_work[1];
    uint32_t id;
    ztn_route route = {.edge_ids = &id, .capacity = 1};
    ztn_scratch scratch = {node_work, 2, edge_work, 1};
    assert(ztn_find_route(&net, 0, 1, ZTN_CAR, scratch, &route) == ZCONTRACT_OK);
    assert(route.count == 1 && id == 1 && fabs(route.travel_time_s / 1.5e99 - 1.0) < 1.0e-12);
    edge.length_m = 1.0;
    unsigned char before[sizeof(route)];
    memcpy(before, &route, sizeof(route));
    assert(ztn_find_route(&net, 0, 1, ZTN_CAR, scratch, &route) == ZCONTRACT_OVERFLOW);
    assert(memcmp(before, &route, sizeof(route)) == 0 && id == 1);
    net.density_capacity = 0.5;
    edge.length_m = DBL_TRUE_MIN;
    edge.speed_limit_mps = 5.0;
    assert(ztn_find_route(&net, 0, 1, ZTN_CAR, scratch, &route) == ZCONTRACT_OK);
    assert(route.count == 1 && id == 1 && route.travel_time_s == DBL_TRUE_MIN);
}

static void subnormal_projection(void)
{
    const ztn_node nodes[] = {{0, 0, 0}, {1, 0, 0}, {2, 1.0e300, 0}};
    const ztn_edge edges[] = {
        {1, 0, 2, 4.0e-24, 1.0, 1, ZTN_CAR, true, false, 0.0},
        {2, 0, 1, 1.0e-25, 1.0, 1, ZTN_CAR, true, false, 0.0},
        {3, 1, 2, 3.0e-24, 1.0, 1, ZTN_CAR, true, false, 0.0}
    };
    const ztn_net net = {nodes, 3, edges, 3, nullptr, 0, 1.0};
    ztn_node_work node_work[3];
    ztn_edge_work edge_work[3];
    uint32_t ids[3];
    ztn_route route = {.edge_ids = ids, .capacity = 3};
    ztn_scratch scratch = {node_work, 3, edge_work, 3};
    assert(ztn_find_route(&net, 0, 2, ZTN_CAR, scratch, &route) == ZCONTRACT_OK);
    assert(route.count == 2 && ids[0] == 2 && ids[1] == 3);
}

#include "test_edges.h"

int main(void)
{
    uint64_t digest = UINT64_C(14695981039346656037);
    downtown(&digest);
    lane_gaps(&digest);
    fail_closed(&digest);
    approach_and_ties(&digest);
    travel_time_range();
    subnormal_projection();
    edge_validation();
    edge_optimality();
    assert(digest == UINT64_C(0xc15f785664cd692c));
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
