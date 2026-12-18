/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zjd_internal.h"
#include <string.h>

static bool graph_alias(const zjd_graph *graph, const void *memory, size_t bytes)
{
    size_t nodes, edges, order;
    if (!zjd_bytes(graph->node_capacity, sizeof *graph->nodes, &nodes) ||
        !zjd_bytes(graph->edge_capacity, sizeof *graph->edges, &edges) ||
        !zjd_bytes(graph->order_capacity, sizeof *graph->order, &order))
        return true;
    return zjd_overlaps(memory, bytes, graph->nodes, nodes) ||
           zjd_overlaps(memory, bytes, graph->edges, edges) ||
           zjd_overlaps(memory, bytes, graph->order, order);
}

static bool higher(const zjd_graph *graph, size_t a, size_t b)
{
    const zjd_node *left = &graph->nodes[a];
    const zjd_node *right = &graph->nodes[b];
    if (left->critical_path_us != right->critical_path_us)
        return left->critical_path_us > right->critical_path_us;
    if (left->job.priority != right->job.priority)
        return left->job.priority > right->job.priority;
    if (left->job.job_id != right->job.job_id)
        return left->job.job_id < right->job.job_id;
    return a < b;
}

static size_t select_worker(const zjd_runtime *runtime, uint64_t mask)
{
    size_t best = ZJD_NOT_FOUND;
    size_t best_load = SIZE_MAX;
    for (size_t i = 0; i < runtime->worker_count; ++i) {
        if (!(mask & (UINT64_C(1) << i)))
            continue;
        size_t load = runtime->workers[i].queue.length + runtime->workers[i].running;
        if (load < best_load) {
            best = i;
            best_load = load;
        }
    }
    return best;
}

static zjd_status enqueue_ready(zjd_runtime *runtime)
{
    zjd_graph *graph = runtime->graph;
    for (;;) {
        size_t pick = ZJD_NOT_FOUND;
        for (size_t i = 0; i < graph->node_count; ++i)
            if (graph->nodes[i].state == ZJD_READY &&
                (pick == ZJD_NOT_FOUND || higher(graph, pick, i)))
                pick = i;
        if (pick == ZJD_NOT_FOUND)
            return ZJD_OK;
        zjd_node *node = &graph->nodes[pick];
        size_t worker = select_worker(runtime, node->job.worker_affinity_mask);
        if (worker == ZJD_NOT_FOUND)
            return ZJD_ERR_AFFINITY;
        zjd_work work = {pick, node->job.worker_affinity_mask};
        zjd_status status = zjd_deque_push(&runtime->workers[worker].queue, work);
        if (status != ZJD_OK)
            return status;
        node->state = ZJD_QUEUED;
    }
}

static zjd_status take(zjd_runtime *runtime, size_t worker, zjd_work *work)
{
    zjd_status status;
    for (;;) {
        status = zjd_deque_pop(&runtime->workers[worker].queue, work);
        if (status != ZJD_OK || runtime->graph->nodes[work->node].state == ZJD_QUEUED)
            break;
    }
    if (status == ZJD_OK)
        return status;
    if (status != ZJD_ERR_EMPTY)
        return status;
    for (size_t offset = 1; offset < runtime->worker_count; ++offset) {
        size_t victim = (worker + offset) % runtime->worker_count;
        for (;;) {
            status = zjd_deque_steal(&runtime->workers[victim].queue, worker, work);
            if (status != ZJD_OK || runtime->graph->nodes[work->node].state == ZJD_QUEUED)
                break;
        }
        if (status == ZJD_OK)
            return status;
        if (status != ZJD_ERR_EMPTY && status != ZJD_ERR_AFFINITY)
            return status;
    }
    return ZJD_ERR_EMPTY;
}

static zjd_status dispatch_worker(zjd_runtime *runtime, size_t at,
                                  zjd_callback callback, void *context)
{
    zjd_worker *worker = &runtime->workers[at];
    zjd_work work;
    zjd_status status = take(runtime, at, &work);
    if (status == ZJD_ERR_EMPTY)
        return ZJD_OK;
    if (status != ZJD_OK)
        return status;
    zjd_node *node = &runtime->graph->nodes[work.node];
    if (!(node->job.worker_affinity_mask & (UINT64_C(1) << at)))
        return ZJD_ERR_AFFINITY;
    zjd_info info = {node->job.job_id, node->critical_path_us, runtime->now_us,
                     node->job.estimated_cost_us, work.node, at};
    node->state = ZJD_RUNNING;
    worker->current = work.node;
    worker->finish_us = runtime->now_us + node->job.estimated_cost_us;
    worker->running = true;
    worker->succeed = !callback || callback(context, &info);
    zjd_hash_u64(&runtime->digest, UINT64_C(1));
    zjd_hash_u64(&runtime->digest, info.job_id);
    zjd_hash_u64(&runtime->digest, at);
    zjd_hash_u64(&runtime->digest, info.start_us);
    return ZJD_OK;
}

static zjd_status dispatch_idle(zjd_runtime *runtime, zjd_callback callback,
                                void *context)
{
    for (size_t i = 0; i < runtime->worker_count; ++i) {
        if (runtime->workers[i].running)
            continue;
        zjd_status status = dispatch_worker(runtime, i, callback, context);
        if (status != ZJD_OK)
            return status;
    }
    return ZJD_OK;
}

static bool all_terminal(const zjd_graph *graph)
{
    for (size_t i = 0; i < graph->node_count; ++i)
        if (graph->nodes[i].state < ZJD_SUCCEEDED)
            return false;
    return true;
}

static uint64_t next_finish(const zjd_runtime *runtime, bool *running)
{
    uint64_t finish = UINT64_MAX;
    *running = false;
    for (size_t i = 0; i < runtime->worker_count; ++i) {
        if (!runtime->workers[i].running)
            continue;
        *running = true;
        if (runtime->workers[i].finish_us < finish)
            finish = runtime->workers[i].finish_us;
    }
    return finish;
}

static zjd_status finish_jobs(zjd_runtime *runtime)
{
    for (size_t i = 0; i < runtime->worker_count; ++i) {
        zjd_worker *worker = &runtime->workers[i];
        if (!worker->running || worker->finish_us != runtime->now_us)
            continue;
        zjd_node *node = &runtime->graph->nodes[worker->current];
        zjd_status status = zjd_complete(runtime->graph, node->job.job_id, worker->succeed);
        if (status != ZJD_OK)
            return status;
        zjd_hash_u64(&runtime->digest, UINT64_C(2));
        zjd_hash_u64(&runtime->digest, node->job.job_id);
        zjd_hash_u64(&runtime->digest, i);
        zjd_hash_u64(&runtime->digest, runtime->now_us);
        zjd_hash_u64(&runtime->digest, (uint64_t)node->state);
        worker->running = false;
        worker->current = ZJD_NOT_FOUND;
    }
    return ZJD_OK;
}

static void record_cancellations(zjd_runtime *runtime)
{
    for (size_t i = 0; i < runtime->graph->node_count; ++i) {
        zjd_node *node = &runtime->graph->nodes[i];
        if (node->state != ZJD_CANCELLED || node->digest_logged)
            continue;
        zjd_hash_u64(&runtime->digest, UINT64_C(3));
        zjd_hash_u64(&runtime->digest, node->job.job_id);
        zjd_hash_u64(&runtime->digest, runtime->now_us);
        node->digest_logged = true;
    }
}

static zjd_status runtime_layout(const zjd_runtime *runtime, const zjd_graph *graph,
                                 const zjd_worker *workers, size_t worker_count,
                                 const zjd_work *storage, size_t queue_capacity)
{
    if (worker_count > SIZE_MAX / queue_capacity)
        return ZJD_ERR_OVERFLOW;
    size_t total = worker_count * queue_capacity;
    size_t worker_bytes, storage_bytes;
    if (!zjd_bytes(worker_count, sizeof *workers, &worker_bytes) ||
        !zjd_bytes(total, sizeof *storage, &storage_bytes))
        return ZJD_ERR_OVERFLOW;
    if (zjd_overlaps(runtime, sizeof *runtime, workers, worker_bytes) ||
        zjd_overlaps(runtime, sizeof *runtime, storage, storage_bytes) ||
        zjd_overlaps(workers, worker_bytes, storage, storage_bytes) ||
        zjd_overlaps(runtime, sizeof *runtime, graph, sizeof *graph) ||
        zjd_overlaps(workers, worker_bytes, graph, sizeof *graph) ||
        zjd_overlaps(storage, storage_bytes, graph, sizeof *graph) ||
        graph_alias(graph, runtime, sizeof *runtime) ||
        graph_alias(graph, workers, worker_bytes) ||
        graph_alias(graph, storage, storage_bytes))
        return ZJD_ERR_ARGUMENT;
    return ZJD_OK;
}

zjd_status zjd_runtime_init(zjd_runtime *runtime, zjd_graph *graph,
                            zjd_worker *workers, size_t worker_count,
                            zjd_work *storage, size_t queue_capacity)
{
    if (!runtime || !zjd_graph_ok(graph) || !workers || !storage ||
        !worker_count || worker_count > ZJD_MAX_WORKERS ||
        !queue_capacity || queue_capacity < graph->node_count)
        return ZJD_ERR_ARGUMENT;
    zjd_status layout = runtime_layout(runtime, graph, workers, worker_count,
                                       storage, queue_capacity);
    if (layout != ZJD_OK)
        return layout;
    memset(runtime, 0, sizeof *runtime);
    memset(workers, 0, worker_count * sizeof *workers);
    runtime->graph = graph;
    runtime->workers = workers;
    runtime->storage = storage;
    runtime->worker_count = worker_count;
    runtime->queue_capacity = queue_capacity;
    runtime->started = true;
    runtime->marker = ZJD_RUNTIME_MARK;
    for (size_t i = 0; i < worker_count; ++i) {
        zjd_status status = zjd_deque_init(&workers[i].queue,
                                           storage + i * queue_capacity, queue_capacity);
        if (status != ZJD_OK)
            return status;
    }
    return zjd_runtime_prepare(runtime);
}

zjd_status zjd_runtime_prepare(zjd_runtime *runtime)
{
    if (!zjd_runtime_ok(runtime))
        return ZJD_ERR_ARGUMENT;
    runtime->started = true;
    zjd_status status = zjd_prepare(runtime->graph);
    if (status != ZJD_OK)
        return status;
    uint64_t total = 0;
    uint64_t mask = runtime->worker_count == ZJD_MAX_WORKERS ?
                    UINT64_MAX : (UINT64_C(1) << runtime->worker_count) - 1;
    for (size_t i = 0; i < runtime->graph->node_count; ++i) {
        const zjd_job *job = &runtime->graph->nodes[i].job;
        if (!(job->worker_affinity_mask & mask))
            return ZJD_ERR_AFFINITY;
        if (job->estimated_cost_us > UINT64_MAX - total)
            return ZJD_ERR_OVERFLOW;
        total += job->estimated_cost_us;
    }
    for (size_t i = 0; i < runtime->worker_count; ++i) {
        runtime->workers[i].queue.top = 0;
        runtime->workers[i].queue.length = 0;
        runtime->workers[i].current = ZJD_NOT_FOUND;
        runtime->workers[i].running = false;
    }
    runtime->now_us = 0;
    runtime->digest = zjd_graph_digest(runtime->graph);
    runtime->started = false;
    return enqueue_ready(runtime);
}

static bool result_ok(const zjd_runtime *runtime, const zjd_result *result)
{
    size_t workers, storage;
    if (!result || !zjd_bytes(runtime->worker_count, sizeof *runtime->workers, &workers) ||
        !zjd_bytes(runtime->worker_count * runtime->queue_capacity,
                   sizeof *runtime->storage, &storage))
        return false;
    return !zjd_overlaps(result, sizeof *result, runtime, sizeof *runtime) &&
           !zjd_overlaps(result, sizeof *result, runtime->graph, sizeof *runtime->graph) &&
           !zjd_overlaps(result, sizeof *result, runtime->workers, workers) &&
           !zjd_overlaps(result, sizeof *result, runtime->storage, storage) &&
           !graph_alias(runtime->graph, result, sizeof *result);
}

static void summarize(zjd_runtime *runtime, zjd_result *result)
{
    memset(result, 0, sizeof *result);
    result->makespan_us = runtime->now_us;
    result->digest = runtime->digest;
    for (size_t i = 0; i < runtime->graph->node_count; ++i) {
        zjd_state state = runtime->graph->nodes[i].state;
        result->succeeded += state == ZJD_SUCCEEDED;
        result->failed += state == ZJD_FAILED;
        result->cancelled += state == ZJD_CANCELLED;
    }
}

zjd_status zjd_execute(zjd_runtime *runtime, zjd_callback callback,
                       void *context, zjd_result *result)
{
    if (!zjd_runtime_ok(runtime) || !result_ok(runtime, result))
        return ZJD_ERR_ARGUMENT;
    if (runtime->started)
        return ZJD_ERR_STATE;
    runtime->started = true;
    record_cancellations(runtime);
    while (!all_terminal(runtime->graph)) {
        zjd_status status = dispatch_idle(runtime, callback, context);
        if (status != ZJD_OK)
            return status;
        bool running;
        uint64_t finish = next_finish(runtime, &running);
        if (!running)
            return ZJD_ERR_STATE;
        runtime->now_us = finish;
        status = finish_jobs(runtime);
        if (status != ZJD_OK)
            return status;
        record_cancellations(runtime);
        status = enqueue_ready(runtime);
        if (status != ZJD_OK)
            return status;
    }
    summarize(runtime, result);
    return ZJD_OK;
}
