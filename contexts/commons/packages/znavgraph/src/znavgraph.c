/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
/* purpose: znavgraph table lifecycle: bounded node and edge tables, dynamic
 * obstacle flags, and the generation counter that invalidates cached paths.
 * Search lives in znavgraph_search.c. */
#include "znavgraph_internal.h"

#include <math.h>

size_t zng_bytes(size_t count, size_t size)
{
    return count > SIZE_MAX / size ? SIZE_MAX : count * size;
}

bool zng_overlap(const void *a, size_t a_bytes, const void *b, size_t b_bytes)
{
    uintptr_t x = (uintptr_t)a;
    uintptr_t y = (uintptr_t)b;
    if (!a || !b || !a_bytes || !b_bytes)
        return false;
    return x <= y ? y - x < a_bytes : x - y < b_bytes;
}

bool zng_spans_alias(const struct zng_span *spans, size_t count)
{
    for (size_t i = 0; i < count; i++) {
        for (size_t j = 0; j < i; j++) {
            if (zng_overlap(spans[i].base, spans[i].bytes, spans[j].base,
                            spans[j].bytes))
                return true;
        }
    }
    return false;
}

bool zng_span_hits(const struct zng_span *spans, size_t count, const void *base,
                   size_t bytes)
{
    for (size_t i = 0; i < count; i++) {
        if (zng_overlap(base, bytes, spans[i].base, spans[i].bytes))
            return true;
    }
    return false;
}

static void zng_touch(struct znavgraph_graph *graph)
{
    graph->generation++;
}

static bool zng_point_finite(struct znavgraph_point p)
{
    return isfinite(p.x) && isfinite(p.y) && isfinite(p.z);
}

enum znavgraph_status znavgraph_graph_init(struct znavgraph_graph *graph,
                                           struct znavgraph_node *nodes,
                                           size_t node_capacity,
                                           struct znavgraph_edge *edges,
                                           size_t edge_capacity,
                                           size_t region_capacity)
{
    size_t node_bytes = zng_bytes(node_capacity, sizeof *nodes);
    size_t edge_bytes = zng_bytes(edge_capacity, sizeof *edges);
    if (!graph)
        return ZNAVGRAPH_INVALID;
    if ((!nodes && node_capacity) || (!edges && edge_capacity))
        return ZNAVGRAPH_INVALID;
    if (zng_overlap(nodes, node_bytes, edges, edge_bytes))
        return ZNAVGRAPH_INVALID;
    *graph = (struct znavgraph_graph){
        .nodes = nodes,
        .node_capacity = node_capacity,
        .edges = edges,
        .edge_capacity = edge_capacity,
        .region_capacity = region_capacity,
        .generation = 1,
    };
    return ZNAVGRAPH_OK;
}

enum znavgraph_status znavgraph_add_node(struct znavgraph_graph *graph,
                                         struct znavgraph_point position,
                                         uint32_t region, uint32_t *node)
{
    uint32_t id;
    if (!graph || !zng_point_finite(position))
        return ZNAVGRAPH_INVALID;
    if (graph->node_capacity && !graph->nodes)
        return ZNAVGRAPH_INVALID;
    if (region >= graph->region_capacity)
        return ZNAVGRAPH_NO_SPACE;
    if (graph->node_count >= graph->node_capacity
        || graph->node_count >= ZNAVGRAPH_NONE)
        return ZNAVGRAPH_NO_SPACE;
    id = (uint32_t)graph->node_count;
    graph->nodes[id] = (struct znavgraph_node){
        .position = position, .region = region, .traversable = true};
    graph->node_count++;
    if ((size_t)region + 1 > graph->region_count)
        graph->region_count = (size_t)region + 1;
    if (node)
        *node = id;
    zng_touch(graph);
    return ZNAVGRAPH_OK;
}

static enum znavgraph_status zng_check_edge(const struct znavgraph_graph *graph,
                                            uint32_t from, uint32_t to,
                                            double cost)
{
    if (!graph)
        return ZNAVGRAPH_INVALID;
    if ((size_t)from >= graph->node_count || (size_t)to >= graph->node_count)
        return ZNAVGRAPH_INVALID;
    if (!(cost > 0.0) || !isfinite(cost))
        return ZNAVGRAPH_INVALID;
    return ZNAVGRAPH_OK;
}

static struct znavgraph_edge zng_make_edge(const struct znavgraph_graph *graph,
                                           uint32_t from, uint32_t to,
                                           double cost)
{
    struct znavgraph_edge edge = {from, to, cost, false, false};
    edge.portal = graph->nodes[from].region != graph->nodes[to].region;
    return edge;
}

enum znavgraph_status znavgraph_add_edge(struct znavgraph_graph *graph,
                                         uint32_t from, uint32_t to,
                                         double cost, uint32_t *edge)
{
    enum znavgraph_status rc = zng_check_edge(graph, from, to, cost);
    if (rc != ZNAVGRAPH_OK)
        return rc;
    if (graph->edge_count >= graph->edge_capacity
        || graph->edge_count >= ZNAVGRAPH_NONE)
        return ZNAVGRAPH_NO_SPACE;
    graph->edges[graph->edge_count] = zng_make_edge(graph, from, to, cost);
    if (edge)
        *edge = (uint32_t)graph->edge_count;
    graph->edge_count++;
    zng_touch(graph);
    return ZNAVGRAPH_OK;
}

enum znavgraph_status znavgraph_add_edge_pair(struct znavgraph_graph *graph,
                                              uint32_t a, uint32_t b,
                                              double cost, uint32_t *forward,
                                              uint32_t *reverse)
{
    enum znavgraph_status rc = zng_check_edge(graph, a, b, cost);
    if (rc != ZNAVGRAPH_OK)
        return rc;
    if (graph->edge_count > graph->edge_capacity
        || graph->edge_capacity - graph->edge_count < 2)
        return ZNAVGRAPH_NO_SPACE;
    if (graph->edge_count + 1 >= ZNAVGRAPH_NONE)
        return ZNAVGRAPH_NO_SPACE;
    graph->edges[graph->edge_count] = zng_make_edge(graph, a, b, cost);
    graph->edges[graph->edge_count + 1] = zng_make_edge(graph, b, a, cost);
    if (forward)
        *forward = (uint32_t)graph->edge_count;
    if (reverse)
        *reverse = (uint32_t)graph->edge_count + 1;
    graph->edge_count += 2;
    zng_touch(graph);
    return ZNAVGRAPH_OK;
}

enum znavgraph_status znavgraph_set_edge_blocked(struct znavgraph_graph *graph,
                                                 uint32_t edge, bool blocked)
{
    if (!graph || (size_t)edge >= graph->edge_count)
        return ZNAVGRAPH_INVALID;
    if (graph->edges[edge].blocked == blocked)
        return ZNAVGRAPH_OK;
    graph->edges[edge].blocked = blocked;
    zng_touch(graph);
    return ZNAVGRAPH_OK;
}

enum znavgraph_status znavgraph_set_node_traversable(struct znavgraph_graph *graph,
                                                     uint32_t node,
                                                     bool traversable)
{
    if (!graph || (size_t)node >= graph->node_count)
        return ZNAVGRAPH_INVALID;
    if (graph->nodes[node].traversable == traversable)
        return ZNAVGRAPH_OK;
    graph->nodes[node].traversable = traversable;
    zng_touch(graph);
    return ZNAVGRAPH_OK;
}

void znavgraph_clear(struct znavgraph_graph *graph)
{
    if (!graph)
        return;
    graph->node_count = 0;
    graph->edge_count = 0;
    graph->region_count = 0;
    zng_touch(graph);
}

uint64_t znavgraph_generation(const struct znavgraph_graph *graph)
{
    return graph ? graph->generation : 0;
}

bool znavgraph_path_stale(const struct znavgraph_graph *graph,
                          const struct znavgraph_path *path)
{
    if (!graph || !path)
        return true;
    return path->generation != graph->generation;
}

static bool zng_has_edge(const struct znavgraph_graph *graph, uint32_t from,
                         uint32_t to)
{
    for (size_t e = 0; e < graph->edge_count; e++) {
        const struct znavgraph_edge *edge = &graph->edges[e];
        if (edge->from == from && edge->to == to && zng_edge_usable(graph, e))
            return true;
    }
    return false;
}

bool znavgraph_path_traversable(const struct znavgraph_graph *graph,
                                const struct znavgraph_path *path)
{
    if (!graph || !path || !path->nodes || path->node_count == 0
        || path->node_count > path->node_capacity)
        return false;
    for (size_t i = 0; i < path->node_count; i++) {
        uint32_t node = path->nodes[i];
        if ((size_t)node >= graph->node_count || !graph->nodes[node].traversable)
            return false;
        if (i && !zng_has_edge(graph, path->nodes[i - 1], node))
            return false;
    }
    return true;
}

bool zng_edge_usable(const struct znavgraph_graph *graph, size_t edge)
{
    const struct znavgraph_edge *e = &graph->edges[edge];
    return !e->blocked && e->from != e->to
        && graph->nodes[e->from].traversable && graph->nodes[e->to].traversable;
}
