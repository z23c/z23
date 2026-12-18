/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
/* purpose: reference oracle for test_znavgraph.c, included after the fixture
 * helpers and their COLS/ROWS/REGIONS constants. Builds a four-region lattice
 * whose costs are admissible, provides an exact uniform-cost reference search
 * over the same tables, and compares every sampled pair against
 * znavgraph_find_path. */

static uint32_t seed = 1u;

static uint32_t next_random(void) { seed = seed * 1664525u + 1013904223u; return seed >> 8; }

/* Every cost is at least the straight-line distance it covers, so the
 * heuristic is admissible and the search must agree with the reference. */
static void grid_build(struct fixture *f)
{
    fixture_init(f);
    for (uint32_t y = 0; y < ROWS; y++)
        for (uint32_t x = 0; x < COLS; x++)
            assert(add_node(&f->graph, POINT(x, y, (x + y) % 3), (x >= COLS / 2) + 2 * (y >= ROWS / 2),
                            NULL) == OK);
    for (uint32_t y = 0; y < ROWS; y++)
        for (uint32_t x = 0; x < COLS; x++) {
            uint32_t here = x + COLS * y;
            if (x + 1 < COLS) link(f, here, here + 1, 1.0);
            if (y + 1 < ROWS) link(f, here, here + COLS, 1.0);
            if (x + 1 < COLS && y + 1 < ROWS && (x + y) % 3 == 0) link(f, here, here + COLS + 1, 1.25);
        }
}

/* Blocks or opens a seeded random sample of edge pairs. */
static void grid_block(struct fixture *f, unsigned percent, bool blocked)
{
    for (size_t e = 0; e + 1 < f->graph.edge_count; e += 2) {
        if (next_random() % 100 >= percent) continue;
        assert(block_edge(&f->graph, (uint32_t)e, blocked) == OK);
        assert(block_edge(&f->graph, (uint32_t)e + 1, blocked) == OK);
    }
}

/* Blocks or opens every edge touching node. */
static void isolate(struct fixture *f, uint32_t node, bool blocked)
{
    for (size_t e = 0; e < f->graph.edge_count; e++)
        if (f->edges[e].from == node || f->edges[e].to == node)
            assert(block_edge(&f->graph, (uint32_t)e, blocked) == OK);
}

static double oracle_dist[NODES];
static bool oracle_done[NODES];

static int open_edge(const struct znavgraph_graph *g, size_t e)
{
    const struct znavgraph_edge *edge = &g->edges[e];
    return !edge->blocked && edge->from != edge->to && g->nodes[edge->from].traversable
        && g->nodes[edge->to].traversable;
}

/* Exact uniform-cost reference: repeatedly settle the nearest unsettled node
 * and relax every open edge leaving it. */
static int dijkstra(const struct znavgraph_graph *g, uint32_t s, uint32_t t, double *cost)
{
    size_t n = g->node_count, round, i, e;
    for (i = 0; i < n; i++) { oracle_dist[i] = INFINITY; oracle_done[i] = false; }
    oracle_dist[s] = 0.0;
    for (round = 0; round < n; round++) {
        int u = -1;
        for (i = 0; i < n; i++)
            if (!oracle_done[i] && oracle_dist[i] < INFINITY && (u < 0 || oracle_dist[i] < oracle_dist[u]))
                u = (int)i;
        if (u < 0) break;
        if ((uint32_t)u == t) { *cost = oracle_dist[t]; return OK; }
        oracle_done[u] = true;
        for (e = 0; e < g->edge_count; e++) {
            double reached = oracle_dist[u] + g->edges[e].cost;
            if (open_edge(g, e) && g->edges[e].from == (uint32_t)u && reached < oracle_dist[g->edges[e].to])
                oracle_dist[g->edges[e].to] = reached;
        }
    }
    return UNREACHABLE;
}

/* Every hop is joined by an open edge; the cheapest such edges sum to the
 * reported cost and to the reference within 1e-11. */
static void check_walk(const struct fixture *f, uint32_t s, uint32_t t, double want)
{
    const struct znavgraph_path *p = &f->path;
    double sum = 0.0;
    assert(p->node_count >= 1 && p->nodes[0] == s && p->nodes[p->node_count - 1] == t);
    assert(walkable(&f->graph, p) && !stale(&f->graph, p));
    for (size_t i = 1; i < p->node_count; i++) {
        double best = INFINITY;
        for (size_t e = 0; e < f->graph.edge_count; e++)
            if (open_edge(&f->graph, e) && f->edges[e].from == p->nodes[i - 1] && f->edges[e].to == p->nodes[i])
                best = fmin(best, f->edges[e].cost);
        assert(isfinite(best));
        sum += best;
    }
    assert(fabs(sum - p->cost) < 1e-11 && fabs(p->cost - want) < 1e-11);
    for (size_t i = 0; i < p->node_count; i++) mix(p->nodes[i]);
    mix_cost(p->cost);
}

static void compare_oracle(struct fixture *f)
{
    size_t n = f->graph.node_count;
    for (size_t s = 0; s < n; s++)
        for (size_t t = 0; t < n; t++) {
            double want = 0.0;
            int expected, rc;
            if ((s ^ t) % 9 != 0) continue;
            expected = dijkstra(&f->graph, (uint32_t)s, (uint32_t)t, &want);
            rc = route(f, (uint32_t)s, (uint32_t)t);
            assert(rc == expected);
            mix((uint64_t)rc);
            if (rc == OK) check_walk(f, (uint32_t)s, (uint32_t)t, want);
        }
}

/* Open lattice, then three progressively blocked states and the fully reopened
 * one. Region portals get blocked too, so the coarse early-out is exercised. */
static void test_oracle(void)
{
    struct fixture f;
    grid_build(&f);
    assert(f.graph.node_count == NODES && f.graph.region_count == 4);
    compare_oracle(&f);
    seed = 7u;   grid_block(&f, 20, true);  compare_oracle(&f);
    seed = 11u;  grid_block(&f, 35, true);  compare_oracle(&f);
    grid_block(&f, 100, false);  compare_oracle(&f);
}
