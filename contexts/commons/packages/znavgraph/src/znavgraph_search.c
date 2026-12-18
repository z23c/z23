/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
/* purpose: deterministic A* over the bounded tables: argument validation,
 * the adjacency index, the search loop and path emission. */
#include "znavgraph_internal.h"

#include <math.h>

static double zng_heuristic(const struct znavgraph_point *a,
                            const struct znavgraph_point *b)
{
    double dx = a->x - b->x;
    double dy = a->y - b->y;
    double dz = a->z - b->z;
    return sqrt(dx * dx + dy * dy + dz * dz);
}

static size_t zng_work_spans(const struct znavgraph_graph *g,
                             const struct znavgraph_workspace *w,
                             struct zng_span out[5])
{
    out[0] = (struct zng_span){g->nodes, zng_bytes(g->node_capacity, sizeof *g->nodes)};
    out[1] = (struct zng_span){g->edges, zng_bytes(g->edge_capacity, sizeof *g->edges)};
    out[2] = (struct zng_span){w->nodes, zng_bytes(w->node_capacity, sizeof *w->nodes)};
    out[3] = (struct zng_span){w->heap, zng_bytes(w->node_capacity, sizeof *w->heap)};
    out[4] = (struct zng_span){w->adjacency, zng_bytes(w->edge_capacity, sizeof *w->adjacency)};
    return 5;
}

enum znavgraph_status zng_check_work(const struct znavgraph_graph *graph,
                                     const struct znavgraph_workspace *work)
{
    struct zng_span spans[5];
    if (!graph || !work)
        return ZNAVGRAPH_INVALID;
    if ((graph->node_count && (!work->nodes || !work->heap))
        || (graph->edge_count && !work->adjacency))
        return ZNAVGRAPH_INVALID;
    if (zng_spans_alias(spans, zng_work_spans(graph, work, spans)))
        return ZNAVGRAPH_INVALID;
    if (graph->node_count >= ZNAVGRAPH_NONE || graph->edge_count >= ZNAVGRAPH_NONE)
        return ZNAVGRAPH_INVALID;
    if (work->node_capacity < graph->node_count || work->edge_capacity < graph->edge_count)
        return ZNAVGRAPH_NO_SPACE;
    return ZNAVGRAPH_OK;
}

static enum znavgraph_status zng_check_query(const struct znavgraph_graph *graph,
                                             uint32_t start, uint32_t goal,
                                             const struct znavgraph_workspace *work,
                                             const struct znavgraph_path *path)
{
    struct zng_span spans[5];
    enum znavgraph_status rc;
    if (!path)
        return ZNAVGRAPH_INVALID;
    rc = zng_check_work(graph, work);
    if (rc != ZNAVGRAPH_OK)
        return rc;
    if ((size_t)start >= graph->node_count || (size_t)goal >= graph->node_count)
        return ZNAVGRAPH_INVALID;
    if (path->node_capacity && !path->nodes)
        return ZNAVGRAPH_INVALID;
    if (zng_span_hits(spans, zng_work_spans(graph, work, spans), path->nodes,
                      zng_bytes(path->node_capacity, sizeof *path->nodes)))
        return ZNAVGRAPH_INVALID;
    return ZNAVGRAPH_OK;
}

void zng_reset_nodes(struct znavgraph_workspace *work, size_t node_count)
{
    for (size_t i = 0; i < node_count; i++) {
        work->nodes[i] = (struct znavgraph_search_node){
            .parent = ZNAVGRAPH_NONE, .heap_index = ZNAVGRAPH_NONE};
    }
    work->heap_size = 0;
}

void zng_build_adjacency(const struct znavgraph_graph *graph,
                         struct znavgraph_workspace *work)
{
    uint32_t running = 0;
    for (size_t i = 0; i < graph->node_count; i++)
        work->nodes[i].edge_count = 0;
    for (size_t e = 0; e < graph->edge_count; e++) {
        if (zng_edge_usable(graph, e))
            work->nodes[graph->edges[e].from].edge_count++;
    }
    for (size_t i = 0; i < graph->node_count; i++) {
        work->nodes[i].first_edge = running;
        work->heap[i] = running;
        running += work->nodes[i].edge_count;
    }
    for (size_t e = 0; e < graph->edge_count; e++) {
        if (!zng_edge_usable(graph, e))
            continue;
        uint32_t from = graph->edges[e].from;
        work->adjacency[work->heap[from]++] = (uint32_t)e;
    }
}

static enum znavgraph_status zng_unreachable(const struct znavgraph_graph *graph,
                                             struct znavgraph_path *path)
{
    path->node_count = 0;
    path->cost = 0.0;
    path->generation = graph->generation;
    return ZNAVGRAPH_UNREACHABLE;
}

static enum znavgraph_status zng_emit_path(const struct znavgraph_graph *graph,
                                           const struct znavgraph_workspace *work,
                                           uint32_t start, uint32_t goal,
                                           struct znavgraph_path *path)
{
    size_t count = 1;
    for (uint32_t v = goal; v != start; v = work->nodes[v].parent)
        count++;
    path->node_count = count;
    path->cost = work->nodes[goal].g;
    if (count > path->node_capacity)
        return ZNAVGRAPH_NO_SPACE;
    for (size_t i = count; i > 0; i--) {
        path->nodes[i - 1] = goal;
        goal = work->nodes[goal].parent;
    }
    path->generation = graph->generation;
    return ZNAVGRAPH_OK;
}

static void zng_relax(const struct znavgraph_graph *graph,
                      struct znavgraph_workspace *work, uint32_t goal,
                      uint32_t u)
{
    uint32_t first = work->nodes[u].first_edge;
    uint32_t count = work->nodes[u].edge_count;
    double gu = work->nodes[u].g;
    for (uint32_t k = 0; k < count; k++) {
        uint32_t e = work->adjacency[first + k];
        uint32_t v = graph->edges[e].to;
        struct znavgraph_search_node *vn = &work->nodes[v];
        double g = gu + graph->edges[e].cost;
        if (vn->state == ZNG_CLOSED || !isfinite(g))
            continue;
        if (vn->state == ZNG_OPEN && g >= vn->g)
            continue;
        vn->g = g;
        vn->f = g + zng_heuristic(&graph->nodes[v].position,
                                  &graph->nodes[goal].position);
        vn->parent = u;
        if (vn->state == ZNG_UNSEEN)
            zng_heap_push(work, v);
        else
            zng_heap_decrease(work, v);
    }
}

static enum znavgraph_status zng_search(const struct znavgraph_graph *graph,
                                        struct znavgraph_workspace *work,
                                        uint32_t start, uint32_t goal,
                                        struct znavgraph_path *path)
{
    work->heap_size = 0;
    work->nodes[start].g = 0.0;
    work->nodes[start].f = zng_heuristic(&graph->nodes[start].position,
                                         &graph->nodes[goal].position);
    zng_heap_push(work, start);
    while (work->heap_size > 0) {
        uint32_t u = zng_heap_pop(work);
        if (u == goal)
            return zng_emit_path(graph, work, start, goal, path);
        work->nodes[u].state = ZNG_CLOSED;
        zng_relax(graph, work, goal, u);
    }
    return zng_unreachable(graph, path);
}

enum znavgraph_status znavgraph_find_path(const struct znavgraph_graph *graph,
                                          uint32_t start, uint32_t goal,
                                          struct znavgraph_workspace *work,
                                          struct znavgraph_path *path)
{
    enum znavgraph_status rc = zng_check_query(graph, start, goal, work, path);
    if (rc != ZNAVGRAPH_OK)
        return rc;
    path->node_count = 0;
    path->cost = 0.0;
    zng_reset_nodes(work, graph->node_count);
    zng_build_adjacency(graph, work);
    if (!graph->nodes[start].traversable || !graph->nodes[goal].traversable)
        return zng_unreachable(graph, path);
    if (graph->nodes[start].region != graph->nodes[goal].region
        && !zng_portals_connect(graph, work, graph->nodes[start].region,
                                graph->nodes[goal].region))
        return zng_unreachable(graph, path);
    if (start == goal)
        return zng_emit_path(graph, work, start, goal, path);
    return zng_search(graph, work, start, goal, path);
}
