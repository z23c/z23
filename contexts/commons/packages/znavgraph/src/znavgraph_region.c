/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
/* purpose: coarse region connectivity over the portal subgraph. Every edge
 * that crosses a region boundary is a portal, so a target region that no
 * portal chain reaches is a proof that the fine search would fail. */
#include "znavgraph_internal.h"

static void zng_seed_region(const struct znavgraph_graph *graph,
                            struct znavgraph_workspace *work,
                            uint32_t region_from, size_t *tail)
{
    for (size_t i = 0; i < graph->node_count; i++) {
        if (graph->nodes[i].region != region_from || !graph->nodes[i].traversable)
            continue;
        work->nodes[i].parent = (uint32_t)i;
        work->heap[(*tail)++] = (uint32_t)i;
    }
}

/* Queue each reached region as a batch of all its traversable nodes.
 * Usable adjacency guarantees that every portal destination is traversable,
 * so its parent mark covers the entire batch and each node queues at most once. */
bool zng_portals_connect(const struct znavgraph_graph *graph,
                         struct znavgraph_workspace *work,
                         uint32_t region_from, uint32_t region_to)
{
    size_t head = 0;
    size_t tail = 0;
    zng_seed_region(graph, work, region_from, &tail);
    while (head < tail) {
        uint32_t u = work->heap[head++];
        uint32_t first = work->nodes[u].first_edge;
        uint32_t count = work->nodes[u].edge_count;
        for (uint32_t k = 0; k < count; k++) {
            uint32_t e = work->adjacency[first + k];
            uint32_t v = graph->edges[e].to;
            if (!graph->edges[e].portal || work->nodes[v].parent != ZNAVGRAPH_NONE)
                continue;
            if (graph->nodes[v].region == region_to) {
                work->heap_size = 0;
                return true;
            }
            zng_seed_region(graph, work, graph->nodes[v].region, &tail);
        }
    }
    work->heap_size = 0;
    return false;
}

enum znavgraph_status znavgraph_regions_connected(
    const struct znavgraph_graph *graph, uint32_t region_a, uint32_t region_b,
    struct znavgraph_workspace *work, bool *connected)
{
    enum znavgraph_status rc = zng_check_work(graph, work);
    if (rc != ZNAVGRAPH_OK)
        return rc;
    if (!connected || (size_t)region_a >= graph->region_count
        || (size_t)region_b >= graph->region_count)
        return ZNAVGRAPH_INVALID;
    if (region_a == region_b) {
        *connected = true;
        return ZNAVGRAPH_OK;
    }
    zng_reset_nodes(work, graph->node_count);
    zng_build_adjacency(graph, work);
    *connected = zng_portals_connect(graph, work, region_a, region_b);
    return ZNAVGRAPH_OK;
}
