/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
/* purpose: znavgraph demonstration program. Two regions joined by a cheap
 * bridge and an expensive detour, plus an isolated region. The route is
 * printed, the bridge closes, the cached path goes stale, the search reroutes,
 * the detour closes too and the coarse region query proves the target out of
 * reach. Every run checks each step and exits 1 on a mismatch; `selftest`
 * adds a final confirmation line for scripts. */
#include "znavgraph/znavgraph.h"

#include <stdio.h>
#include <string.h>

enum { NODES = 7, EDGES = 16 };

struct world {
    struct znavgraph_node nodes[NODES];
    struct znavgraph_edge edges[EDGES];
    struct znavgraph_search_node search[NODES];
    uint32_t heap[NODES];
    uint32_t adjacency[EDGES];
    uint32_t route[NODES];
    uint32_t kept[NODES];
    struct znavgraph_graph graph;
    struct znavgraph_workspace work;
    struct znavgraph_path cached;
    struct znavgraph_path path;
    uint32_t bridge;
    uint32_t detour;
    int failures;
};

static void expect(struct world *w, int condition, const char *name)
{
    if (condition)
        return;
    fprintf(stderr, "znavgraph: selftest failed: %s\n", name);
    w->failures++;
}

static void world_link(struct world *w, uint32_t a, uint32_t b, double cost)
{
    uint32_t forward, reverse;
    expect(w, znavgraph_add_edge_pair(&w->graph, a, b, cost, &forward, &reverse)
                 == ZNAVGRAPH_OK, "edge pair");
    expect(w, forward + 1 == reverse, "paired identifiers");
}

static void world_build(struct world *w)
{
    static const double position[NODES][3] = {
        {0, 0, 0}, {1, 0, 0}, {2, 0, 0}, {3, 0, 0}, {4, 0, 0}, {3, 1, 1}, {9, 9, 0}};
    static const uint32_t region[NODES] = {0, 0, 0, 1, 1, 1, 2};
    uint32_t node;
    memset(w, 0, sizeof *w);
    expect(w, znavgraph_graph_init(&w->graph, w->nodes, NODES, w->edges, EDGES, 3)
                 == ZNAVGRAPH_OK, "graph init");
    for (uint32_t i = 0; i < NODES; i++) {
        struct znavgraph_point p = {position[i][0], position[i][1], position[i][2]};
        expect(w, znavgraph_add_node(&w->graph, p, region[i], &node) == ZNAVGRAPH_OK
                     && node == i, "node");
    }
    world_link(w, 0, 1, 1.0);
    world_link(w, 1, 2, 1.0);
    world_link(w, 3, 4, 1.0);
    world_link(w, 4, 5, 2.0);
    expect(w, znavgraph_add_edge_pair(&w->graph, 2, 3, 1.0, &w->bridge, NULL)
                 == ZNAVGRAPH_OK, "bridge");
    expect(w, znavgraph_add_edge_pair(&w->graph, 2, 5, 10.0, &w->detour, NULL)
                 == ZNAVGRAPH_OK, "detour");
    w->work = (struct znavgraph_workspace){
        .nodes = w->search, .node_capacity = NODES, .heap = w->heap,
        .adjacency = w->adjacency, .edge_capacity = EDGES};
    w->path = (struct znavgraph_path){.nodes = w->route, .node_capacity = NODES};
    w->cached = (struct znavgraph_path){.nodes = w->kept, .node_capacity = NODES};
}

static enum znavgraph_status search(struct world *w, uint32_t from, uint32_t to)
{
    return znavgraph_find_path(&w->graph, from, to, &w->work, &w->path);
}

static void show(const struct world *w, enum znavgraph_status rc, uint32_t from,
                 uint32_t to, const char *label)
{
    printf("%s: %u -> %u ", label, from, to);
    if (rc != ZNAVGRAPH_OK) {
        puts(rc == ZNAVGRAPH_UNREACHABLE ? "unreachable" : "invalid query");
        return;
    }
    printf("cost %.3f generation %llu via", w->path.cost,
           (unsigned long long)w->path.generation);
    for (size_t i = 0; i < w->path.node_count; i++)
        printf(" %u", w->path.nodes[i]);
    putchar('\n');
}

static void close_pair(struct world *w, uint32_t edge, bool blocked)
{
    expect(w, znavgraph_set_edge_blocked(&w->graph, edge, blocked) == ZNAVGRAPH_OK,
           "edge edit");
    expect(w, znavgraph_set_edge_blocked(&w->graph, edge + 1, blocked) == ZNAVGRAPH_OK,
           "edge edit");
}

static void regions(struct world *w, uint32_t a, uint32_t b, bool want)
{
    bool connected = !want;
    expect(w, znavgraph_regions_connected(&w->graph, a, b, &w->work, &connected)
                 == ZNAVGRAPH_OK && connected == want, "region query");
    printf("regions %u and %u: %sconnected by open portals\n", a, b,
           connected ? "" : "not ");
}

static void scenario(struct world *w)
{
    enum znavgraph_status rc = search(w, 0, 4);
    show(w, rc, 0, 4, "route");
    expect(w, rc == ZNAVGRAPH_OK && w->path.cost == 4.0 && w->path.node_count == 5,
           "initial route");
    rc = znavgraph_find_path(&w->graph, 0, 4, &w->work, &w->cached);
    expect(w, rc == ZNAVGRAPH_OK && !znavgraph_path_stale(&w->graph, &w->cached),
           "fresh cache");
    show(w, search(w, 0, 6), 0, 6, "isolated");
    expect(w, search(w, 0, 6) == ZNAVGRAPH_UNREACHABLE, "isolated region");
    close_pair(w, w->bridge, true);
    puts("bridge closed");
    expect(w, znavgraph_path_stale(&w->graph, &w->cached), "stale after block");
    expect(w, !znavgraph_path_traversable(&w->graph, &w->cached), "blocked walk");
    rc = search(w, 0, 4);
    show(w, rc, 0, 4, "route");
    expect(w, rc == ZNAVGRAPH_OK && w->path.cost == 14.0 && w->path.node_count == 5,
           "reroute");
    expect(w, znavgraph_path_traversable(&w->graph, &w->path), "reroute walk");
    close_pair(w, w->detour, true);
    puts("detour closed");
    rc = search(w, 0, 4);
    show(w, rc, 0, 4, "route");
    expect(w, rc == ZNAVGRAPH_UNREACHABLE && w->path.node_count == 0, "cut off");
    regions(w, 0, 1, false);
    regions(w, 0, 0, true);
    close_pair(w, w->bridge, false);
    close_pair(w, w->detour, false);
    puts("bridge and detour opened");
    rc = search(w, 0, 4);
    show(w, rc, 0, 4, "route");
    expect(w, rc == ZNAVGRAPH_OK && w->path.cost == 4.0, "restored route");
    regions(w, 0, 1, true);
}

int main(int argc, char **argv)
{
    struct world w;
    if (argc > 2 || (argc == 2 && strcmp(argv[1], "selftest") != 0)) {
        fputs("usage: znavgraph [selftest]\n", stderr);
        return 2;
    }
    world_build(&w);
    scenario(&w);
    if (w.failures != 0) {
        fprintf(stderr, "znavgraph: %d failed check(s)\n", w.failures);
        return 1;
    }
    if (argc == 2)
        puts("znavgraph selftest ok");
    return 0;
}
