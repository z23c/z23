/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#undef NDEBUG
#include <assert.h>
#include "znavgraph/znavgraph.h"
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

enum { COLS = 12, ROWS = 8, NODES = COLS * ROWS, EDGES = 6 * NODES, REGIONS = 8 };
#define POINT(x, y, z) ((struct znavgraph_point){(x), (y), (z)})
#define OK ZNAVGRAPH_OK
#define UNREACHABLE ZNAVGRAPH_UNREACHABLE
#define INVALID ZNAVGRAPH_INVALID
#define NO_SPACE ZNAVGRAPH_NO_SPACE
#define find_path znavgraph_find_path
#define add_node znavgraph_add_node
#define add_edge znavgraph_add_edge
#define add_pair znavgraph_add_edge_pair
#define block_edge znavgraph_set_edge_blocked
#define walk_node znavgraph_set_node_traversable
#define regions znavgraph_regions_connected
#define walkable znavgraph_path_traversable
#define stale znavgraph_path_stale
#define gen znavgraph_generation

struct fixture {
    struct znavgraph_node nodes[NODES];
    struct znavgraph_edge edges[EDGES];
    struct znavgraph_search_node search[NODES];
    uint32_t heap[NODES], adjacency[EDGES], route[NODES];
    struct znavgraph_graph graph;
    struct znavgraph_workspace work;
    struct znavgraph_path path;
};

static uint64_t digest = UINT64_C(14695981039346656037);

static void mix(uint64_t value) { digest = (digest ^ value) * UINT64_C(1099511628211); }
static void mix_cost(double cost) { mix(cost < 1e12 ? (uint64_t)llround(cost * 1e9) : UINT64_MAX); }

static void fixture_init(struct fixture *f)
{
    assert(znavgraph_graph_init(&f->graph, f->nodes, NODES, f->edges, EDGES, REGIONS) == OK);
    f->work = (struct znavgraph_workspace){.nodes = f->search, .node_capacity = NODES, .heap = f->heap,
                                          .adjacency = f->adjacency, .edge_capacity = EDGES};
    f->path = (struct znavgraph_path){.nodes = f->route, .node_capacity = NODES};
}
static enum znavgraph_status route(struct fixture *f, uint32_t s, uint32_t t)
{
    return find_path(&f->graph, s, t, &f->work, &f->path);
}
static void pair(struct fixture *f, uint32_t a, uint32_t b, double cost)
{
    assert(add_pair(&f->graph, a, b, cost, NULL, NULL) == OK);
}
static void link(struct fixture *f, uint32_t a, uint32_t b, double scale)
{
    struct znavgraph_point p = f->graph.nodes[a].position, q = f->graph.nodes[b].position;
    double dx = p.x - q.x, dy = p.y - q.y, dz = p.z - q.z;
    pair(f, a, b, scale * sqrt(dx * dx + dy * dy + dz * dz));
}

#include "znavgraph_oracle.inc"

static void test_stale(void)
{
    struct fixture f;
    struct znavgraph_path cached;
    uint32_t kept[NODES];
    uint64_t before;
    grid_build(&f);
    cached = f.path;
    cached.nodes = kept;
    assert(find_path(&f.graph, 0, 95, &f.work, &cached) == OK && !stale(&f.graph, &cached));
    before = gen(&f.graph);
    isolate(&f, 0, true);  /* three pairs touch the corner node */
    assert(gen(&f.graph) == before + 6);
    assert(stale(&f.graph, &cached) && !walkable(&f.graph, &cached));
    assert(route(&f, 0, 95) == UNREACHABLE && f.path.node_count == 0 && f.path.cost == 0.0);
    assert(f.path.generation == gen(&f.graph) && route(&f, 95, 0) == UNREACHABLE);
    isolate(&f, 0, false);
    assert(gen(&f.graph) == before + 12 && stale(&f.graph, &cached));
    assert(route(&f, 0, 95) == OK && f.path.cost == cached.cost);
    assert(walk_node(&f.graph, 0, false) == OK && gen(&f.graph) == before + 13);
    assert(route(&f, 0, 95) == UNREACHABLE && route(&f, 95, 0) == UNREACHABLE);
    assert(walk_node(&f.graph, 0, false) == OK && gen(&f.graph) == before + 13);  /* no-op edit */
    assert(walk_node(&f.graph, 0, true) == OK && gen(&f.graph) == before + 14);
    assert(route(&f, 0, 95) == OK && f.path.cost == cached.cost);
}

struct rooms {
    uint32_t bridge, detour;
};
/* Region 0: 0-1-2. Region 1: 3-4-5. Bridge 2->3 costs 1, detour 2->5 costs 10,
 * both bidirectional. Node 6 sits alone in region 5. */
static void rooms_build(struct fixture *f, struct rooms *r)
{
    static const double xyz[7][3] = {
        {0, 0, 0}, {1, 0, 0}, {2, 0, 0}, {3, 0, 0}, {4, 0, 0}, {3, 1, 1}, {9, 9, 0}};
    static const uint32_t region[7] = {0, 0, 0, 1, 1, 1, 5};
    uint32_t id = ZNAVGRAPH_NONE;
    fixture_init(f);
    for (uint32_t i = 0; i < 7; i++)
        assert(add_node(&f->graph, POINT(xyz[i][0], xyz[i][1], xyz[i][2]), region[i], &id) == OK && id == i);
    pair(f, 0, 1, 1.0);  pair(f, 1, 2, 1.0);  pair(f, 3, 4, 1.0);  pair(f, 4, 5, 2.0);
    assert(add_pair(&f->graph, 2, 3, 1.0, &r->bridge, NULL) == OK);
    assert(add_pair(&f->graph, 2, 5, 10.0, &r->detour, NULL) == OK && f->graph.region_count == 6);
}
static int expect_route(struct fixture *f, uint32_t s, uint32_t t, double cost, uint32_t count)
{
    enum znavgraph_status rc = route(f, s, t);
    assert(rc == (count ? OK : UNREACHABLE) && f->path.cost == cost && f->path.node_count == count);
    mix((uint64_t)rc);  mix_cost(cost);  mix(count);
    for (size_t i = 0; i < count; i++) mix(f->path.nodes[i]);
    return rc;
}
static int connected(struct fixture *f, uint32_t a, uint32_t b)
{
    bool result = false;
    assert(regions(&f->graph, a, b, &f->work, &result) == OK);
    mix(result);
    return result;
}

static void test_reroute(void)
{
    struct fixture f, other;
    struct rooms r, r2;
    rooms_build(&f, &r);
    assert(expect_route(&f, 0, 4, 4.0, 5) == OK);
    assert(f.path.nodes[0] == 0 && f.path.nodes[2] == 2 && f.path.nodes[3] == 3);
    assert(r.bridge + 1 < r.detour && f.edges[r.bridge].portal && !f.edges[0].portal);
    assert(block_edge(&f.graph, r.bridge, true) == OK && gen(&f.graph) == 15);
    assert(expect_route(&f, 0, 4, 14.0, 5) == OK);  /* clean reroute over the detour */
    assert(f.path.nodes[3] == 5 && walkable(&f.graph, &f.path));
    assert(expect_route(&f, 4, 0, 4.0, 5) == OK);  /* the reverse bridge is still open */
    /* A second, independently built world reproduces the route byte for byte. */
    rooms_build(&other, &r2);
    assert(block_edge(&other.graph, r2.bridge, true) == OK);
    assert(route(&other, 0, 4) == OK && route(&f, 0, 4) == OK);
    assert(other.path.cost == f.path.cost && other.path.node_count == f.path.node_count);
    assert(memcmp(other.route, f.route, f.path.node_count * sizeof *f.route) == 0);
}

/* Blocking one direction of each portal isolates region 0 from region 1 while
 * region 1 still reaches region 0: the coarse query is directed like the
 * edges it summarises. */
static void test_directed(void)
{
    struct fixture f;
    struct rooms r;
    uint64_t generation;
    rooms_build(&f, &r);
    generation = gen(&f.graph);
    assert(block_edge(&f.graph, r.bridge, true) == OK && gen(&f.graph) == generation + 1);
    assert(block_edge(&f.graph, r.bridge, true) == OK && gen(&f.graph) == generation + 1);  /* no-op */
    assert(block_edge(&f.graph, r.detour, true) == OK);
    assert(expect_route(&f, 0, 4, 0.0, 0) == UNREACHABLE);  /* exactly unreachable */
    assert(!stale(&f.graph, &f.path) && !walkable(&f.graph, &f.path));  /* fresh negative result */
    assert(f.path.generation == gen(&f.graph));
    assert(!connected(&f, 0, 1) && connected(&f, 1, 0) && !connected(&f, 0, 5));
    assert(connected(&f, 0, 0) && expect_route(&f, 0, 6, 0.0, 0) == UNREACHABLE);
    assert(walk_node(&f.graph, 3, false) == OK);
    assert(connected(&f, 1, 0) && expect_route(&f, 4, 0, 14.0, 5) == OK);
    assert(block_edge(&f.graph, r.detour + 1, true) == OK);
    assert(!connected(&f, 1, 0) && expect_route(&f, 4, 0, 0.0, 0) == UNREACHABLE);
    assert(walk_node(&f.graph, 3, true) == OK);
    assert(connected(&f, 1, 0) && expect_route(&f, 4, 0, 4.0, 5) == OK);
    assert(block_edge(&f.graph, r.detour + 1, false) == OK && block_edge(&f.graph, r.detour, false) == OK);
    assert(block_edge(&f.graph, r.bridge, false) == OK);
    assert(expect_route(&f, 0, 4, 4.0, 5) == OK && connected(&f, 0, 1));
    assert(expect_route(&f, 0, 0, 0.0, 1) == OK && gen(&f.graph) == generation + 8);
}

static void test_costs(void)
{
    struct fixture f;
    struct znavgraph_point origin = {0, 0, 0};
    static const double bad[] = {0.0, -1.0, -DBL_MIN, NAN, INFINITY, -INFINITY};
    uint32_t id = ZNAVGRAPH_NONE;
    fixture_init(&f);
    assert(add_edge(&f.graph, 0, 1, 1.0, NULL) == INVALID);  /* no nodes yet */
    for (uint32_t i = 0; i < 4; i++) assert(add_node(&f.graph, origin, 0, &id) == OK && id == i);
    for (size_t i = 0; i < 6; i++) {
        assert(add_edge(&f.graph, 0, 1, bad[i], NULL) == INVALID);
        assert(add_pair(&f.graph, 0, 1, bad[i], NULL, NULL) == INVALID);
    }
    assert(f.graph.edge_count == 0 && add_edge(&f.graph, 1, 4, 1.0, NULL) == INVALID);
    assert(add_node(&f.graph, POINT(NAN, 0, 0), 0, NULL) == INVALID);
    assert(add_node(&f.graph, POINT(0, INFINITY, 0), 0, NULL) == INVALID);
    assert(add_node(&f.graph, POINT(0, 0, -INFINITY), 0, NULL) == INVALID);
    assert(add_node(&f.graph, origin, REGIONS, NULL) == NO_SPACE && f.graph.node_count == 4);
    assert(add_edge(&f.graph, 1, 2, DBL_MAX, &id) == OK && id == 0);
    assert(add_edge(&f.graph, 2, 3, DBL_MAX, &id) == OK && id == 1);
    assert(expect_route(&f, 1, 2, DBL_MAX, 2) == OK);      /* the largest finite cost is valid */
    assert(expect_route(&f, 1, 3, 0.0, 0) == UNREACHABLE); /* the only route overflows */
    assert(add_edge(&f.graph, 1, 2, DBL_MIN, &id) == OK && id == 2);
    assert(expect_route(&f, 1, 2, DBL_MIN, 2) == OK);      /* parallel edge, cheaper wins */
    assert(expect_route(&f, 1, 3, DBL_MAX, 3) == OK);      /* finite again through the cheap hop */
    assert(add_node(&f.graph, origin, REGIONS - 1, &id) == OK && id == 4 && f.graph.region_count == REGIONS);
    assert(add_edge(&f.graph, 4, 4, 1.0, &id) == OK && id == 3);  /* a self-loop is stored ... */
    assert(expect_route(&f, 4, 4, 0.0, 1) == OK);                 /* ... but never taken */
}

/* Two equal-cost routes to node 3 through node 1 or node 2: equal f resolves
 * to the lower identifier on every run. */
static void test_ties(void)
{
    struct fixture f;
    fixture_init(&f);
    assert(add_node(&f.graph, POINT(0, 0, 0), 0, NULL) == OK);
    assert(add_node(&f.graph, POINT(1, 1, 0), 0, NULL) == OK);
    assert(add_node(&f.graph, POINT(1, -1, 0), 0, NULL) == OK);
    assert(add_node(&f.graph, POINT(2, 0, 0), 0, NULL) == OK);
    pair(&f, 0, 1, 2.0);  pair(&f, 0, 2, 2.0);  pair(&f, 1, 3, 2.0);  pair(&f, 2, 3, 2.0);
    assert(expect_route(&f, 0, 3, 4.0, 3) == OK);
    assert(f.path.nodes[1] == 1 && f.path.nodes[2] == 3);
}

static void test_full(void)
{
    struct fixture f;
    struct znavgraph_point origin = {0, 0, 0};
    uint32_t id = ZNAVGRAPH_NONE;
    fixture_init(&f);
    while (f.graph.node_count < NODES) assert(add_node(&f.graph, origin, 0, NULL) == OK);
    assert(add_node(&f.graph, origin, 0, NULL) == NO_SPACE);  /* node table full */
    while (f.graph.edge_count < EDGES - 1) assert(add_edge(&f.graph, 0, 1, 1.0, NULL) == OK);
    assert(add_pair(&f.graph, 0, 1, 1.0, NULL, NULL) == NO_SPACE);  /* one slot left */
    assert(f.graph.edge_count == EDGES - 1);
    assert(add_edge(&f.graph, 1, 0, 1.0, &id) == OK && id == EDGES - 1);
    assert(add_edge(&f.graph, 0, 1, 1.0, NULL) == NO_SPACE);  /* edge table full */
    assert(route(&f, 0, 1) == OK && f.path.cost == 1.0);
    znavgraph_clear(&f.graph);
    assert(f.graph.node_count == 0 && f.graph.edge_count == 0 && f.graph.region_count == 0);
    assert(add_node(&f.graph, origin, 0, &id) == OK && id == 0);
}

static void test_null_guards(void)
{
    struct fixture f;
    struct rooms r;
    struct znavgraph_graph zero, g;
    bool result;
    memset(&zero, 0, sizeof zero);
    rooms_build(&f, &r);
    assert(znavgraph_graph_init(NULL, f.nodes, 1, f.edges, 1, 1) == INVALID);
    assert(znavgraph_graph_init(&g, NULL, 4, f.edges, 4, 1) == INVALID);
    assert(znavgraph_graph_init(&g, f.nodes, 4, NULL, 4, 1) == INVALID);
    assert(znavgraph_graph_init(&g, f.nodes, 4, (struct znavgraph_edge *)(void *)f.nodes, 4, 1) == INVALID);
    assert(add_node(NULL, POINT(0, 0, 0), 0, NULL) == INVALID && add_edge(NULL, 0, 1, 1.0, NULL) == INVALID);
    assert(add_edge(&f.graph, 0, 7, 1.0, NULL) == INVALID);
    assert(add_node(&zero, POINT(0, 0, 0), 0, NULL) == NO_SPACE);  /* zeroed graph */
    assert(find_path(&zero, 0, 0, &f.work, &f.path) == INVALID);
    assert(find_path(NULL, 0, 1, &f.work, &f.path) == INVALID);
    assert(find_path(&f.graph, 0, 1, NULL, &f.path) == INVALID);
    assert(find_path(&f.graph, 0, 1, &f.work, NULL) == INVALID);
    assert(find_path(&f.graph, 7, 1, &f.work, &f.path) == INVALID);
    assert(find_path(&f.graph, 0, 7, &f.work, &f.path) == INVALID);
    assert(regions(&f.graph, 0, 1, &f.work, NULL) == INVALID);
    assert(regions(&f.graph, 0, 6, &f.work, &result) == INVALID);
    assert(regions(NULL, 0, 1, &f.work, &result) == INVALID);
    assert(block_edge(&f.graph, 12, true) == INVALID && block_edge(NULL, 0, true) == INVALID);
    assert(walk_node(&f.graph, 7, false) == INVALID && walk_node(NULL, 0, false) == INVALID);
    assert(gen(NULL) == 0);
    znavgraph_clear(NULL);
    assert(stale(NULL, &f.path) && stale(&f.graph, NULL));
    assert(!walkable(NULL, &f.path) && !walkable(&f.graph, NULL));
    assert(stale(&f.graph, &f.path) && !walkable(&f.graph, &f.path));
}

static void test_alias_guards(void)
{
    struct fixture f;
    struct rooms r;
    struct znavgraph_path p;
    struct znavgraph_workspace w;
    bool result;
    rooms_build(&f, &r);
    p = f.path;
    p.nodes = (uint32_t *)(void *)f.nodes;  /* output over the node table */
    assert(find_path(&f.graph, 0, 1, &f.work, &p) == INVALID);
    w = f.work;
    w.adjacency = (uint32_t *)(void *)f.nodes;  /* scratch over the node table */
    assert(find_path(&f.graph, 0, 1, &w, &f.path) == INVALID);
    assert(regions(&f.graph, 0, 1, &w, &result) == INVALID);
    w = f.work;  w.nodes = (struct znavgraph_search_node *)(void *)f.edges;
    assert(find_path(&f.graph, 0, 1, &w, &f.path) == INVALID);
    w = f.work;  w.nodes = NULL;
    assert(find_path(&f.graph, 0, 1, &w, &f.path) == INVALID);
    w = f.work;  w.heap = NULL;
    assert(find_path(&f.graph, 0, 1, &w, &f.path) == INVALID);
    w = f.work;  w.adjacency = NULL;
    assert(find_path(&f.graph, 0, 1, &w, &f.path) == INVALID);
    w = f.work;  w.edge_capacity = 11;
    assert(find_path(&f.graph, 0, 1, &w, &f.path) == NO_SPACE);
    w = f.work;  w.node_capacity = 6;
    assert(find_path(&f.graph, 0, 1, &w, &f.path) == NO_SPACE);
    p = f.path;  p.nodes = NULL;
    assert(find_path(&f.graph, 0, 1, &f.work, &p) == INVALID);
    p = f.path;  p.node_capacity = 2;
    assert(find_path(&f.graph, 0, 4, &f.work, &p) == NO_SPACE);
    assert(p.node_count == 5 && p.cost == 4.0);  /* the required length is reported */
    assert(expect_route(&f, 0, 4, 4.0, 5) == OK);
    p = f.path;
    p.nodes[1] = 6;
    assert(!walkable(&f.graph, &p));  /* 0->6 has no edge */
    p.nodes[1] = 1;
    p.node_capacity = 0;
    assert(!walkable(&f.graph, &p));  /* count beyond capacity */
    p = f.path;
    p.nodes = NULL;
    assert(!walkable(&f.graph, &p));
    assert(walk_node(&f.graph, 1, false) == OK);
    assert(!walkable(&f.graph, &f.path) && stale(&f.graph, &f.path));
    assert(walk_node(&f.graph, 1, true) == OK);
    /* Walkable again, yet still stale: only a fresh search re-establishes optimality. */
    assert(walkable(&f.graph, &f.path) && stale(&f.graph, &f.path));
    assert(route(&f, 0, 4) == OK && !stale(&f.graph, &f.path));
    /* A region with no traversable node reaches nothing. */
    assert(walk_node(&f.graph, 6, false) == OK && !connected(&f, 5, 0));
}

static void test_region_chain(void)
{
    struct fixture f;
    static const uint32_t region[] = {0, 1, 1, 2};
    double cost;
    bool reached;
    fixture_init(&f);
    for (uint32_t i = 0; i < 4; i++)
        assert(add_node(&f.graph, POINT(i, 0, 0), region[i], NULL) == OK);
    for (uint32_t i = 0; i < 3; i++) assert(add_edge(&f.graph, i, i + 1, 1.0, NULL) == OK);
    assert(dijkstra(&f.graph, 0, 3, &cost) == OK && cost == 3.0);
    assert(route(&f, 0, 3) == OK && f.path.cost == cost && f.path.node_count == 4);
    for (uint32_t i = 0; i < 4; i++) assert(f.route[i] == i);
    assert(regions(&f.graph, 2, 0, &f.work, &reached) == OK && !reached);
    assert(block_edge(&f.graph, 1, true) == OK);
    assert(regions(&f.graph, 0, 2, &f.work, &reached) == OK && reached);
    assert(route(&f, 0, 3) == UNREACHABLE);
}

int main(void)
{
    test_oracle();
    test_region_chain();
    test_stale();
    test_reroute();
    test_directed();
    test_costs();
    test_ties();
    test_full();
    test_null_guards();
    test_alias_guards();
    assert(digest == UINT64_C(0x5d4041df102e5467));
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
