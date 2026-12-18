/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zmg_internal.h"

#include <math.h>
#include <string.h>

bool zmg_overlap(const void *a, size_t a_size, const void *b, size_t b_size)
{
    uintptr_t left = (uintptr_t)a;
    uintptr_t right = (uintptr_t)b;
    if (a_size == 0 || b_size == 0) return false;
    return left <= right ? right - left < a_size : left - right < b_size;
}

size_t zmg_find_node(const zmg_graph *graph, uint32_t id)
{
    size_t lower = 0, upper = graph->node_count;
    while (lower < upper) {
        size_t mid = lower + (upper - lower) / 2;
        if (graph->nodes[mid].node_id < id) lower = mid + 1;
        else upper = mid;
    }
    return lower;
}

bool zmg_known_node(const zmg_graph *graph, size_t index, uint32_t id)
{
    return index < graph->node_count && graph->nodes[index].node_id == id;
}

static bool edge_before(zmg_edge a, zmg_edge b)
{
    if (a.from_id != b.from_id) return a.from_id < b.from_id;
    if (a.to_id != b.to_id) return a.to_id < b.to_id;
    return a.kind < b.kind;
}

bool zmg_valid_dt(double seconds)
{
    return isfinite(seconds) && seconds >= 0;
}

static bool timing_valid(const zmg_node *node)
{
    if (!zmg_valid_dt(node->time_limit_s) || !zmg_valid_dt(node->elapsed_s) ||
        node->elapsed_s > node->time_limit_s) return false;
    if (node->state == ZMG_FAILED)
        return node->time_limit_s > 0 && node->elapsed_s == node->time_limit_s;
    return node->time_limit_s == 0 || node->elapsed_s < node->time_limit_s;
}

static bool node_valid(const zmg_node *node)
{
    if ((unsigned)node->kind > ZMG_OPTIONAL_BONUS || node->target_count == 0 ||
        (unsigned)node->state > ZMG_STRANDED || node->current_count > node->target_count)
        return false;
    if (!timing_valid(node)) return false;
    if (node->state == ZMG_LOCKED || node->state == ZMG_STRANDED)
        return node->current_count == 0 && node->elapsed_s == 0;
    return (node->state == ZMG_SUCCEEDED) == (node->current_count == node->target_count);
}

static bool map_edges(const zmg_graph *graph, zmg_topology *topology)
{
    for (size_t i = 0; i < graph->edge_count; ++i) {
        zmg_edge edge = graph->edges[i];
        if (edge.from_id == edge.to_id || (unsigned)edge.kind > ZMG_MUTUAL_EXCLUSION ||
            (i && !edge_before(graph->edges[i - 1], edge))) return false;
        size_t from = zmg_find_node(graph, edge.from_id);
        size_t to = zmg_find_node(graph, edge.to_id);
        if (!zmg_known_node(graph, from, edge.from_id) || !zmg_known_node(graph, to, edge.to_id))
            return false;
        topology->from[i] = from;
        topology->to[i] = to;
    }
    return true;
}

static bool sort_nodes(const zmg_graph *graph, zmg_topology *topology)
{
    size_t incoming[ZMG_MAX_NODES] = {0};
    for (size_t e = 0; e < graph->edge_count; ++e) ++incoming[topology->to[e]];
    for (size_t i = 0; i < graph->node_count; ++i) {
        size_t next = 0;
        while (next < graph->node_count && incoming[next] != 0) ++next;
        if (next == graph->node_count) return false;
        topology->order[i] = next;
        incoming[next] = SIZE_MAX;
        for (size_t e = 0; e < graph->edge_count; ++e) {
            if (topology->from[e] == next) --incoming[topology->to[e]];
        }
    }
    return true;
}

bool zmg_map(const zmg_graph *graph, zmg_topology *topology)
{
    if (!graph || graph->node_count > ZMG_MAX_NODES || graph->edge_count > ZMG_MAX_EDGES ||
        (graph->started && graph->node_count == 0)) return false;
    for (size_t i = 0; i < graph->node_count; ++i) {
        if (!node_valid(&graph->nodes[i])) return false;
        if (!graph->started && graph->nodes[i].state != ZMG_LOCKED) return false;
        if (i && graph->nodes[i - 1].node_id >= graph->nodes[i].node_id) return false;
    }
    return map_edges(graph, topology) && sort_nodes(graph, topology);
}

bool zmg_add_node(zmg_graph *graph, zmg_node node)
{
    if (!zmg_validate(graph) || graph->started || graph->node_count == ZMG_MAX_NODES ||
        node.state != ZMG_LOCKED || !node_valid(&node)) return false;
    size_t at = zmg_find_node(graph, node.node_id);
    if (zmg_known_node(graph, at, node.node_id)) return false;
    memmove(graph->nodes + at + 1, graph->nodes + at,
            (graph->node_count - at) * sizeof(node));
    zmg_node *dest = &graph->nodes[at];
    memset(dest, 0, sizeof(*dest));
    dest->node_id = node.node_id;
    dest->kind = node.kind;
    dest->target_count = node.target_count;
    dest->time_limit_s = node.time_limit_s > 0 ? node.time_limit_s : 0;
    dest->require_all_prereqs = node.require_all_prereqs;
    ++graph->node_count;
    return true;
}

bool zmg_add_edge(zmg_graph *graph, zmg_edge edge)
{
    if (!zmg_validate(graph) || graph->started || graph->edge_count == ZMG_MAX_EDGES)
        return false;
    zmg_graph staged;
    memcpy(&staged, graph, sizeof(staged));
    size_t at = 0;
    while (at < staged.edge_count && edge_before(staged.edges[at], edge)) ++at;
    memmove(staged.edges + at + 1, staged.edges + at,
            (staged.edge_count - at) * sizeof(edge));
    staged.edges[at].from_id = edge.from_id;
    staged.edges[at].to_id = edge.to_id;
    staged.edges[at].kind = edge.kind;
    ++staged.edge_count;
    if (!zmg_validate(&staged)) return false;
    memcpy(graph, &staged, sizeof(*graph));
    return true;
}
