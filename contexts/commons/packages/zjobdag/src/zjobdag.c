/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zjd_internal.h"
#include <string.h>

static zjd_status refresh(zjd_graph *graph)
{
    size_t head = 0;
    size_t count = 0;
    for (size_t i = 0; i < graph->node_count; ++i) {
        graph->nodes[i].visit = graph->nodes[i].fanin;
        if (!graph->nodes[i].fanin)
            graph->order[count++] = i;
    }
    while (head < count) {
        size_t at = graph->order[head++];
        for (size_t e = graph->nodes[at].first_out; e != ZJD_NOT_FOUND;
             e = graph->edges[e].next_out) {
            zjd_node *next = &graph->nodes[graph->edges[e].successor];
            if (next->visit && !--next->visit)
                graph->order[count++] = graph->edges[e].successor;
        }
    }
    if (count != graph->node_count)
        return ZJD_ERR_CYCLE;
    for (size_t i = graph->node_count; i > 0; --i) {
        size_t at = graph->order[i - 1];
        uint64_t downstream = 0;
        for (size_t e = graph->nodes[at].first_out; e != ZJD_NOT_FOUND;
             e = graph->edges[e].next_out) {
            uint64_t value = graph->nodes[graph->edges[e].successor].critical_path_us;
            if (value > downstream)
                downstream = value;
        }
        uint64_t cost = graph->nodes[at].job.estimated_cost_us;
        if (downstream > UINT64_MAX - cost)
            return ZJD_ERR_OVERFLOW;
        graph->nodes[at].critical_path_us = cost + downstream;
    }
    return ZJD_OK;
}

static zjd_status graph_layout(const zjd_graph *graph, const zjd_node *nodes,
                               size_t node_capacity, const zjd_edge *edges,
                               size_t edge_capacity, const size_t *order,
                               size_t order_capacity)
{
    size_t node_bytes, edge_bytes, order_bytes;
    if (!zjd_bytes(node_capacity, sizeof *nodes, &node_bytes) ||
        !zjd_bytes(edge_capacity, sizeof *edges, &edge_bytes) ||
        !zjd_bytes(order_capacity, sizeof *order, &order_bytes))
        return ZJD_ERR_OVERFLOW;
    if (zjd_overlaps(graph, sizeof *graph, nodes, node_bytes) ||
        zjd_overlaps(graph, sizeof *graph, order, order_bytes) ||
        zjd_overlaps(nodes, node_bytes, order, order_bytes) ||
        (edge_capacity && (zjd_overlaps(graph, sizeof *graph, edges, edge_bytes) ||
         zjd_overlaps(nodes, node_bytes, edges, edge_bytes) ||
         zjd_overlaps(order, order_bytes, edges, edge_bytes))))
        return ZJD_ERR_ARGUMENT;
    return ZJD_OK;
}

zjd_status zjd_init(zjd_graph *graph, zjd_node *nodes, size_t node_capacity,
                    zjd_edge *edges, size_t edge_capacity,
                    size_t *order, size_t order_capacity)
{
    if (!graph || !nodes || !order || !node_capacity ||
        order_capacity < node_capacity || (edge_capacity && !edges))
        return ZJD_ERR_ARGUMENT;
    zjd_status status = graph_layout(graph, nodes, node_capacity, edges,
                                     edge_capacity, order, order_capacity);
    if (status != ZJD_OK)
        return status;
    memset(graph, 0, sizeof *graph);
    graph->nodes = nodes;
    graph->edges = edges;
    graph->order = order;
    graph->node_capacity = node_capacity;
    graph->edge_capacity = edge_capacity;
    graph->order_capacity = order_capacity;
    graph->marker = ZJD_GRAPH_MARK;
    return ZJD_OK;
}

zjd_status zjd_add_job(zjd_graph *graph, const zjd_job *job)
{
    if (!zjd_graph_ok(graph) || !job || graph->sealed ||
        !job->estimated_cost_us || !job->worker_affinity_mask ||
        (unsigned)job->priority > ZJD_PRIORITY_URGENT)
        return ZJD_ERR_ARGUMENT;
    for (size_t i = 0; i < graph->node_count; ++i)
        if (graph->nodes[i].job.job_id == job->job_id)
            return ZJD_ERR_DUPLICATE;
    if (graph->node_count == graph->node_capacity)
        return ZJD_ERR_CAPACITY;
    zjd_node node = {0};
    node.job = *job;
    node.critical_path_us = job->estimated_cost_us;
    node.first_in = node.first_out = ZJD_NOT_FOUND;
    node.last_in = node.last_out = ZJD_NOT_FOUND;
    graph->nodes[graph->node_count++] = node;
    return ZJD_OK;
}

size_t zjd_find(const zjd_graph *graph, uint64_t job_id)
{
    if (!zjd_graph_ok(graph))
        return ZJD_NOT_FOUND;
    for (size_t i = 0; i < graph->node_count; ++i)
        if (graph->nodes[i].job.job_id == job_id)
            return i;
    return ZJD_NOT_FOUND;
}

static void append_edge(zjd_graph *graph, size_t predecessor, size_t successor)
{
    size_t e = graph->edge_count++;
    zjd_node *pred = &graph->nodes[predecessor];
    zjd_node *succ = &graph->nodes[successor];
    graph->edges[e] = (zjd_edge){predecessor, successor, ZJD_NOT_FOUND, ZJD_NOT_FOUND};
    if (pred->last_out == ZJD_NOT_FOUND)
        pred->first_out = e;
    else
        graph->edges[pred->last_out].next_out = e;
    if (succ->last_in == ZJD_NOT_FOUND)
        succ->first_in = e;
    else
        graph->edges[succ->last_in].next_in = e;
    pred->last_out = succ->last_in = e;
    ++pred->fanout;
    ++succ->fanin;
}

static void rollback_edge(zjd_graph *graph, size_t old_out, size_t old_in)
{
    size_t e = --graph->edge_count;
    size_t pred_at = graph->edges[e].predecessor;
    size_t succ_at = graph->edges[e].successor;
    zjd_node *pred = &graph->nodes[pred_at];
    zjd_node *succ = &graph->nodes[succ_at];
    if (old_out == ZJD_NOT_FOUND)
        pred->first_out = ZJD_NOT_FOUND;
    else
        graph->edges[old_out].next_out = ZJD_NOT_FOUND;
    if (old_in == ZJD_NOT_FOUND)
        succ->first_in = ZJD_NOT_FOUND;
    else
        graph->edges[old_in].next_in = ZJD_NOT_FOUND;
    pred->last_out = old_out;
    succ->last_in = old_in;
    --pred->fanout;
    --succ->fanin;
}

zjd_status zjd_add_edge(zjd_graph *graph, uint64_t predecessor_id,
                        uint64_t successor_id)
{
    if (!zjd_graph_ok(graph) || graph->sealed)
        return ZJD_ERR_ARGUMENT;
    size_t pred = zjd_find(graph, predecessor_id);
    size_t succ = zjd_find(graph, successor_id);
    if (pred == ZJD_NOT_FOUND || succ == ZJD_NOT_FOUND)
        return ZJD_ERR_NOT_FOUND;
    if (pred == succ)
        return ZJD_ERR_CYCLE;
    for (size_t e = graph->nodes[pred].first_out; e != ZJD_NOT_FOUND;
         e = graph->edges[e].next_out)
        if (graph->edges[e].successor == succ)
            return ZJD_ERR_DUPLICATE;
    if (graph->edge_count == graph->edge_capacity)
        return ZJD_ERR_CAPACITY;
    size_t old_out = graph->nodes[pred].last_out;
    size_t old_in = graph->nodes[succ].last_in;
    append_edge(graph, pred, succ);
    zjd_status status = refresh(graph);
    if (status == ZJD_OK)
        return status;
    rollback_edge(graph, old_out, old_in);
    (void)refresh(graph);
    return status;
}

zjd_status zjd_prepare(zjd_graph *graph)
{
    if (!zjd_graph_ok(graph))
        return ZJD_ERR_ARGUMENT;
    zjd_status status = refresh(graph);
    if (status != ZJD_OK)
        return status;
    graph->sealed = true;
    for (size_t i = 0; i < graph->node_count; ++i) {
        zjd_node *node = &graph->nodes[i];
        node->remaining = node->fanin;
        node->state = node->fanin ? ZJD_PENDING : ZJD_READY;
        node->digest_logged = false;
    }
    return ZJD_OK;
}

static bool terminal(zjd_state state)
{
    return state == ZJD_SUCCEEDED || state == ZJD_FAILED || state == ZJD_CANCELLED;
}

static zjd_status cancel_reach(zjd_graph *graph, size_t start)
{
    for (size_t i = 0; i < graph->node_count; ++i)
        graph->nodes[i].visit = 0;
    size_t length = 1;
    graph->order[0] = start;
    graph->nodes[start].visit = 1;
    while (length) {
        size_t at = graph->order[--length];
        zjd_node *node = &graph->nodes[at];
        if (terminal(node->state))
            continue;
        if (node->state == ZJD_RUNNING)
            return ZJD_ERR_STATE;
        node->state = ZJD_CANCELLED;
        for (size_t e = node->first_out; e != ZJD_NOT_FOUND;
             e = graph->edges[e].next_out) {
            size_t next = graph->edges[e].successor;
            if (graph->nodes[next].remaining)
                --graph->nodes[next].remaining;
            if (!graph->nodes[next].visit) {
                graph->nodes[next].visit = 1;
                graph->order[length++] = next;
            }
        }
    }
    return ZJD_OK;
}

zjd_status zjd_complete(zjd_graph *graph, uint64_t job_id, bool succeeded)
{
    if (!zjd_graph_ok(graph) || !graph->sealed)
        return ZJD_ERR_ARGUMENT;
    size_t at = zjd_find(graph, job_id);
    if (at == ZJD_NOT_FOUND)
        return ZJD_ERR_NOT_FOUND;
    if (graph->nodes[at].state != ZJD_RUNNING)
        return ZJD_ERR_STATE;
    graph->nodes[at].state = succeeded ? ZJD_SUCCEEDED : ZJD_FAILED;
    for (size_t e = graph->nodes[at].first_out; e != ZJD_NOT_FOUND;
         e = graph->edges[e].next_out) {
        size_t next = graph->edges[e].successor;
        zjd_node *node = &graph->nodes[next];
        if (!node->remaining)
            return ZJD_ERR_STATE;
        --node->remaining;
        if (!succeeded) {
            zjd_status status = cancel_reach(graph, next);
            if (status != ZJD_OK)
                return status;
        } else if (!node->remaining && node->state == ZJD_PENDING) {
            node->state = ZJD_READY;
        }
    }
    return ZJD_OK;
}

zjd_status zjd_cancel(zjd_graph *graph, uint64_t job_id)
{
    if (!zjd_graph_ok(graph) || !graph->sealed)
        return ZJD_ERR_ARGUMENT;
    size_t at = zjd_find(graph, job_id);
    if (at == ZJD_NOT_FOUND)
        return ZJD_ERR_NOT_FOUND;
    if (terminal(graph->nodes[at].state) || graph->nodes[at].state == ZJD_RUNNING)
        return ZJD_ERR_STATE;
    return cancel_reach(graph, at);
}

uint64_t zjd_graph_digest(const zjd_graph *graph)
{
    if (!zjd_graph_ok(graph))
        return 0;
    uint64_t digest = ZJD_HASH_BASIS;
    zjd_hash_u64(&digest, UINT64_C(0x5a4a444731));
    zjd_hash_u64(&digest, graph->node_count);
    zjd_hash_u64(&digest, graph->edge_count);
    for (size_t i = 0; i < graph->node_count; ++i) {
        const zjd_node *node = &graph->nodes[i];
        zjd_hash_u64(&digest, node->job.job_id);
        zjd_hash_u64(&digest, node->job.estimated_cost_us);
        zjd_hash_u64(&digest, node->job.worker_affinity_mask);
        zjd_hash_u64(&digest, (uint64_t)node->job.priority);
        zjd_hash_u64(&digest, node->critical_path_us);
        zjd_hash_u64(&digest, node->fanin);
        zjd_hash_u64(&digest, node->fanout);
    }
    for (size_t i = 0; i < graph->edge_count; ++i) {
        zjd_hash_u64(&digest, graph->nodes[graph->edges[i].predecessor].job.job_id);
        zjd_hash_u64(&digest, graph->nodes[graph->edges[i].successor].job.job_id);
    }
    return digest;
}
