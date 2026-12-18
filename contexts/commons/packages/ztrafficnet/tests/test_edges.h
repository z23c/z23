/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */

static void reject_edge_query(struct city *c, uint32_t goal, uint32_t vehicle_class)
{
    memset(c->ids, 0xa5, sizeof(c->ids));
    c->route.count = 29;
    c->route.travel_time_s = -1.0;
    unsigned char before[sizeof(*c)];
    memcpy(before, c, sizeof(before));
    assert(ztn_find_route(&c->net, 4, goal, vehicle_class, c->scratch, &c->route) ==
           ZCONTRACT_INVALID_ARG);
    assert(memcmp(before, c, sizeof(before)) == 0);
}

static void edge_validation(void)
{
    struct city c = {};
    grid(&c);
    reject_edge_query(&c, 7, 0);
    reject_edge_query(&c, 7, ZTN_CAR | ZTN_BUS);
    reject_edge_query(&c, UINT32_MAX, ZTN_CAR);

    c.edges[0].live_density = 1.01;
    reject_edge_query(&c, 7, ZTN_CAR);
    grid(&c);
    const double invalid_capacities[] = {0.0, -0.25, 1.01, NAN};
    for (size_t i = 0; i < sizeof(invalid_capacities) / sizeof(invalid_capacities[0]); ++i) {
        c.net.density_capacity = invalid_capacities[i];
        reject_edge_query(&c, 7, ZTN_CAR);
    }
    grid(&c);
    c.net.node_count = 0;
    reject_edge_query(&c, 7, ZTN_CAR);

    grid(&c);
    c.turns[0].turn_penalty_s = -0.25;
    reject_edge_query(&c, 7, ZTN_CAR);
    grid(&c);
    c.turns[0].out_edge = street_id(6, 7);
    reject_edge_query(&c, 7, ZTN_CAR);
    grid(&c);
    c.net.turn_count = 2;
    c.turns[1] = c.turns[0];
    reject_edge_query(&c, 7, ZTN_CAR);
    c.turns[1] = (ztn_turn){street_id(0, 4), street_id(4, 8), ALL_CLASSES, 2.75};
    reject_edge_query(&c, 7, ZTN_CAR);

    grid(&c);
    c.nodes[0].node_id = 1;
    c.nodes[1].node_id = 0;
    reject_edge_query(&c, 7, ZTN_CAR);
    grid(&c);
    ztn_edge first = c.edges[0];
    c.edges[0] = c.edges[1];
    c.edges[1] = first;
    reject_edge_query(&c, 7, ZTN_CAR);
}

static double oracle_edge_cost(const ztn_net *net, const ztn_edge *edge, uint32_t vehicle_class)
{
    if (edge->closed_flag || !(edge->vehicle_class_mask & vehicle_class)) return INFINITY;
    return (edge->length_m / edge->speed_limit_mps) *
           (1.0 + 0.15 * pow(edge->live_density / net->density_capacity, 4.0));
}

static double oracle_turn_cost(const ztn_net *net, const ztn_edge *in, const ztn_edge *out,
                               uint32_t vehicle_class)
{
    if (in->to_node != out->from_node) return INFINITY;
    for (size_t i = 0; i < net->turn_count; ++i) {
        const ztn_turn *turn = &net->turns[i];
        if (turn->in_edge == in->edge_id && turn->out_edge == out->edge_id)
            return turn->allowed_mask & vehicle_class ? turn->turn_penalty_s : INFINITY;
    }
    return 0.0;
}

/* Each pass extends the previous arrival-edge distances by one edge. */
static void bellman_ford(const ztn_net *net, uint32_t start, uint32_t vehicle_class,
                         double distance[EDGE_COUNT])
{
    double edge_cost[EDGE_COUNT];
    for (size_t i = 0; i < EDGE_COUNT; ++i) {
        edge_cost[i] = oracle_edge_cost(net, &net->edges[i], vehicle_class);
        distance[i] = net->edges[i].from_node == start ? edge_cost[i] : INFINITY;
    }
    for (size_t pass = 1; pass < EDGE_COUNT; ++pass) {
        double next[EDGE_COUNT];
        memcpy(next, distance, sizeof(next));
        bool improved = false;
        for (size_t in = 0; in < EDGE_COUNT; ++in) {
            if (!isfinite(distance[in])) continue;
            for (size_t out = 0; out < EDGE_COUNT; ++out) {
                double turn = oracle_turn_cost(net, &net->edges[in], &net->edges[out], vehicle_class);
                double candidate = distance[in] + turn + edge_cost[out];
                if (candidate < next[out]) {
                    next[out] = candidate;
                    improved = true;
                }
            }
        }
        if (!improved) break;
        memcpy(distance, next, sizeof(next));
    }
}

static const ztn_edge *oracle_edge(const ztn_net *net, uint32_t id)
{
    for (size_t i = 0; i < net->edge_count; ++i)
        if (net->edges[i].edge_id == id) return &net->edges[i];
    assert(false);
    return nullptr;
}

static double path_cost(const struct city *c, uint32_t start, uint32_t goal, uint32_t vehicle_class)
{
    const ztn_edge *previous = nullptr;
    uint32_t node = start;
    double cost = 0.0;
    assert(c->route.count <= c->route.capacity);
    for (size_t i = 0; i < c->route.count; ++i) {
        const ztn_edge *edge = oracle_edge(&c->net, c->route.edge_ids[i]);
        assert(edge->from_node == node);
        if (previous) cost += oracle_turn_cost(&c->net, previous, edge, vehicle_class);
        cost += oracle_edge_cost(&c->net, edge, vehicle_class);
        previous = edge;
        node = edge->to_node;
    }
    assert(node == goal);
    return cost;
}

static void check_optimal_routes(struct city *c, uint32_t vehicle_class)
{
    for (uint32_t start = 0; start < NODE_COUNT; ++start) {
        double distance[EDGE_COUNT], best[NODE_COUNT];
        bellman_ford(&c->net, start, vehicle_class, distance);
        for (size_t i = 0; i < NODE_COUNT; ++i) best[i] = INFINITY;
        for (size_t i = 0; i < EDGE_COUNT; ++i) {
            uint32_t to = c->edges[i].to_node;
            best[to] = fmin(best[to], distance[i]);
        }
        best[start] = 0.0;
        for (uint32_t goal = 0; goal < NODE_COUNT; ++goal) {
            assert(ztn_find_route(&c->net, start, goal, vehicle_class, c->scratch, &c->route) ==
                   ZCONTRACT_OK);
            assert(fabs(c->route.travel_time_s - best[goal]) <= 1.0e-9);
            assert(fabs(c->route.travel_time_s - path_cost(c, start, goal, vehicle_class)) <= 1.0e-9);
        }
    }
}

static void edge_optimality(void)
{
    struct city c = {};
    grid(&c);
    c.turns[1] = c.turns[0];
    c.turns[0] = (ztn_turn){street_id(0, 4), street_id(4, 8), ALL_CLASSES, 2.75};
    c.net.turn_count = 2;
    street(&c, 4, 5)->live_density = 0.9;
    street(&c, 5, 6)->live_density = 0.4;
    street(&c, 9, 10)->live_density = 0.7;
    street(&c, 6, 7)->closed_flag = true;
    check_optimal_routes(&c, ZTN_CAR);
    check_optimal_routes(&c, ZTN_BUS);
    assert(ztn_find_route(&c.net, 0, 8, ZTN_CAR, c.scratch, &c.route) == ZCONTRACT_OK);
    assert(c.route.travel_time_s == 18.75);
}
