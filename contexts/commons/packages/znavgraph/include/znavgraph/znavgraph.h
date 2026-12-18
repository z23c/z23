/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZNAVGRAPH_H
#define ZNAVGRAPH_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

enum znavgraph_status {
    ZNAVGRAPH_OK = 0,
    ZNAVGRAPH_UNREACHABLE = 1,
    ZNAVGRAPH_INVALID = 2,
    ZNAVGRAPH_NO_SPACE = 3
};

/* Node and edge identifier meaning "none"; never a valid table index. */
constexpr uint32_t ZNAVGRAPH_NONE = UINT32_MAX;

struct znavgraph_point {
    double x;
    double y;
    double z;
};

/* Node table entry. Coordinates are finite. Every node belongs to one region
 * and region identifiers are dense: 0 .. region_count - 1. */
struct znavgraph_node {
    struct znavgraph_point position;
    uint32_t region;
    bool traversable;
};

/* Directed edge table entry. cost is finite and strictly positive. blocked is
 * the dynamic obstacle flag. portal is set by the library and is true exactly
 * when the endpoints lie in different regions. */
struct znavgraph_edge {
    uint32_t from;
    uint32_t to;
    double cost;
    bool blocked;
    bool portal;
};

/* Caller-owned bounded tables. Build the tables through the API: every
 * successful edit advances generation, so a cached path compares its own
 * generation against the graph to detect staleness in constant time. */
struct znavgraph_graph {
    struct znavgraph_node *nodes;
    size_t node_capacity;
    size_t node_count;
    struct znavgraph_edge *edges;
    size_t edge_capacity;
    size_t edge_count;
    size_t region_capacity;
    size_t region_count;
    uint64_t generation;
};

struct znavgraph_path {
    uint32_t *nodes;
    size_t node_capacity;
    size_t node_count;
    double cost;
    uint64_t generation;
};

/* Per-node search state plus the adjacency index, all caller-owned. Set the
 * pointers and capacities; every search overwrites the remaining fields.
 * node_capacity and edge_capacity must cover the graph's node and edge
 * counts. Nothing here is allocated by the library. */
struct znavgraph_search_node {
    double g;
    double f;
    uint32_t parent;
    uint32_t heap_index;
    uint32_t first_edge;
    uint32_t edge_count;
    uint8_t state;
};

struct znavgraph_workspace {
    struct znavgraph_search_node *nodes;
    size_t node_capacity;
    uint32_t *heap;
    uint32_t *adjacency;
    size_t edge_capacity;
    size_t heap_size;
};

enum znavgraph_status znavgraph_graph_init(struct znavgraph_graph *graph,
                                           struct znavgraph_node *nodes,
                                           size_t node_capacity,
                                           struct znavgraph_edge *edges,
                                           size_t edge_capacity,
                                           size_t region_capacity);

/* Appends a node; region must be below region_capacity. node may be NULL. */
enum znavgraph_status znavgraph_add_node(struct znavgraph_graph *graph,
                                         struct znavgraph_point position,
                                         uint32_t region, uint32_t *node);

/* Appends a directed edge from an existing node to an existing node. cost
 * must be finite and strictly positive. edge may be NULL. */
enum znavgraph_status znavgraph_add_edge(struct znavgraph_graph *graph,
                                         uint32_t from, uint32_t to,
                                         double cost, uint32_t *edge);

/* Undirected link as two directed edges with equal cost. Either both are
 * appended or neither. forward and reverse may be NULL. */
enum znavgraph_status znavgraph_add_edge_pair(struct znavgraph_graph *graph,
                                              uint32_t a, uint32_t b,
                                              double cost, uint32_t *forward,
                                              uint32_t *reverse);

/* Dynamic obstacle edits. Blocking an already blocked edge (or the node
 * equivalent) succeeds without advancing the generation. */
enum znavgraph_status znavgraph_set_edge_blocked(struct znavgraph_graph *graph,
                                                 uint32_t edge, bool blocked);
enum znavgraph_status znavgraph_set_node_traversable(struct znavgraph_graph *graph,
                                                     uint32_t node,
                                                     bool traversable);

/* Drops every node and edge; identifiers restart from zero. */
void znavgraph_clear(struct znavgraph_graph *graph);

uint64_t znavgraph_generation(const struct znavgraph_graph *graph);

/* True when path was computed under a different generation than graph, or
 * when either argument is missing. An empty result computed under the
 * current generation, such as a fresh unreachable answer, is not stale. */
bool znavgraph_path_stale(const struct znavgraph_graph *graph,
                          const struct znavgraph_path *path);

/* Exact walk: every node on the path is traversable and every consecutive
 * pair is joined by an unblocked edge. Empty or malformed paths are false. */
bool znavgraph_path_traversable(const struct znavgraph_graph *graph,
                                const struct znavgraph_path *path);

/* Coarse connectivity: true when region_b can be reached from region_a
 * through unblocked portal edges, or when both are the same region (the
 * coarse view cannot rule a same-region target out). false is a proof that
 * every fine search between the two regions is unreachable. Linear time. */
enum znavgraph_status znavgraph_regions_connected(
    const struct znavgraph_graph *graph, uint32_t region_a, uint32_t region_b,
    struct znavgraph_workspace *work, bool *connected);

/* Deterministic A* with a straight-line heuristic, ordered by f then by node
 * identifier. The result is optimal when every edge cost is at least the
 * straight-line distance it covers. Nodes are listed from start to goal. An
 * untraversable endpoint, an unreachable target, or a target whose every
 * route overflows the cost range yields ZNAVGRAPH_UNREACHABLE with an empty
 * path and the current generation. On ZNAVGRAPH_NO_SPACE node_count reports
 * the required length. */
enum znavgraph_status znavgraph_find_path(const struct znavgraph_graph *graph,
                                          uint32_t start, uint32_t goal,
                                          struct znavgraph_workspace *work,
                                          struct znavgraph_path *path);

#ifdef __cplusplus
}
#endif

#endif /* ZNAVGRAPH_H */
