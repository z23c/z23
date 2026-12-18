/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zjobdag/zjobdag.h"
#undef NDEBUG
#include <assert.h>
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

enum { NODES = 16, EDGES = 32, WORKERS = 4 };
typedef struct {
    zjd_node nodes[NODES];
    zjd_edge edges[EDGES];
    size_t order[NODES];
    zjd_graph graph;
    zjd_worker workers[WORKERS];
    zjd_work storage[WORKERS * NODES];
    zjd_runtime runtime;
} fixture;

typedef struct {
    fixture *f;
    size_t starts[NODES];
    size_t sequence[NODES];
    size_t count;
    size_t worker[NODES];
    uint64_t start[NODES];
    uint64_t finish[NODES];
    uint64_t fail_id;
    bool fail;
} execution;

static uint64_t proof_digest;

static void graph_init(fixture *f)
{
    memset(f, 0, sizeof *f);
    assert(zjd_init(&f->graph, f->nodes, NODES, f->edges, EDGES,
                    f->order, NODES) == ZJD_OK);
}

static size_t add(fixture *f, uint64_t id, uint64_t cost, uint64_t mask,
                  zjd_priority priority)
{
    zjd_job job = {id, cost, mask, priority};
    assert(zjd_add_job(&f->graph, &job) == ZJD_OK);
    return zjd_find(&f->graph, id);
}

static void link(fixture *f, uint64_t predecessor, uint64_t successor)
{
    assert(zjd_add_edge(&f->graph, predecessor, successor) == ZJD_OK);
}

static bool observe(void *context, const zjd_info *info)
{
    execution *log = context;
    fixture *f = log->f;
    size_t at = info->node;
    assert(at < NODES && zjd_find(&f->graph, info->job_id) == at);
    assert(f->nodes[at].state == ZJD_RUNNING && log->starts[at]++ == 0);
    assert(info->estimated_cost_us && info->worker < f->runtime.worker_count);
    assert(f->nodes[at].job.worker_affinity_mask & (UINT64_C(1) << info->worker));
    for (size_t e = 0; e < f->graph.edge_count; ++e) {
        if (f->edges[e].successor != at)
            continue;
        size_t pred = f->edges[e].predecessor;
        assert(f->nodes[pred].state == ZJD_SUCCEEDED);
        assert(log->finish[pred] <= info->start_us);
    }
    log->worker[at] = info->worker;
    log->start[at] = info->start_us;
    log->finish[at] = info->start_us + info->estimated_cost_us;
    log->sequence[log->count++] = at;
    return !log->fail || info->job_id != log->fail_id;
}

static zjd_result execute(fixture *f, execution *log, size_t workers)
{
    memset(log, 0, sizeof *log);
    log->f = f;
    zjd_result result;
    assert(zjd_runtime_init(&f->runtime, &f->graph, f->workers, workers,
                            f->storage, NODES) == ZJD_OK);
    assert(zjd_execute(&f->runtime, observe, log, &result) == ZJD_OK);
    assert(log->count + result.cancelled == f->graph.node_count);
    return result;
}

static zjd_result replay(fixture *f, execution *log)
{
    bool fail = log->fail;
    uint64_t fail_id = log->fail_id;
    memset(log, 0, sizeof *log);
    log->f = f;
    log->fail = fail;
    log->fail_id = fail_id;
    zjd_result result;
    assert(zjd_runtime_prepare(&f->runtime) == ZJD_OK);
    assert(zjd_execute(&f->runtime, observe, log, &result) == ZJD_OK);
    return result;
}

static size_t position(const execution *log, size_t node)
{
    for (size_t i = 0; i < log->count; ++i)
        if (log->sequence[i] == node)
            return i;
    return ZJD_NOT_FOUND;
}

static void diamond_and_stages(void)
{
    fixture f;
    execution log, again;
    graph_init(&f);
    size_t a = add(&f, 10, 4, 3, ZJD_PRIORITY_NORMAL);
    size_t b = add(&f, 20, 3, 3, ZJD_PRIORITY_NORMAL);
    size_t c = add(&f, 30, 2, 3, ZJD_PRIORITY_HIGH);
    size_t d = add(&f, 40, 1, 3, ZJD_PRIORITY_NORMAL);
    size_t e = add(&f, 50, 2, 3, ZJD_PRIORITY_LOW);
    size_t g = add(&f, 60, 1, 3, ZJD_PRIORITY_NORMAL);
    size_t h = add(&f, 70, 1, 3, ZJD_PRIORITY_NORMAL);
    link(&f, 10, 20); link(&f, 10, 30); link(&f, 20, 40); link(&f, 30, 40);
    link(&f, 40, 50); link(&f, 20, 60); link(&f, 60, 70); link(&f, 50, 70);
    assert(f.nodes[a].critical_path_us == 11 && f.nodes[d].critical_path_us == 4);
    assert(f.nodes[a].fanout == 2 && f.nodes[d].fanin == 2 && f.nodes[h].fanin == 2);
    uint64_t graph_digest = zjd_graph_digest(&f.graph);
    zjd_result first = execute(&f, &log, 1);
    assert(first.succeeded == 7 && !first.failed && !first.cancelled);
    assert(first.makespan_us == 14 && graph_digest == zjd_graph_digest(&f.graph));
    assert(position(&log, a) < position(&log, b));
    assert(position(&log, a) < position(&log, c));
    assert(position(&log, b) < position(&log, d));
    assert(position(&log, c) < position(&log, d));
    assert(position(&log, d) < position(&log, e));
    assert(position(&log, b) < position(&log, g));
    assert(position(&log, e) < position(&log, h));
    assert(position(&log, g) < position(&log, h));
    again.fail = true; again.fail_id = 999;
    zjd_result second = replay(&f, &again);
    assert(first.digest == second.digest && first.makespan_us == second.makespan_us);
    assert(log.count == again.count && !memcmp(log.sequence, again.sequence,
                                               log.count * sizeof *log.sequence));
    assert(zjd_execute(&f.runtime, observe, &again, &second) == ZJD_ERR_STATE);
    proof_digest = first.digest;
}

static void critical_graph(fixture *f)
{
    graph_init(f);
    add(f, 1, 30, 1, ZJD_PRIORITY_NORMAL);
    add(f, 2, 30, 1, ZJD_PRIORITY_NORMAL);
    add(f, 3, 30, 1, ZJD_PRIORITY_NORMAL);
    for (uint64_t id = 10; id < 16; ++id)
        add(f, id, 1, 3, ZJD_PRIORITY_URGENT);
    link(f, 1, 2); link(f, 2, 3);
}

static void critical_path_and_workers(void)
{
    fixture one, two;
    execution serial_log, parallel_log;
    critical_graph(&one);
    zjd_result serial = execute(&one, &serial_log, 1);
    assert(one.nodes[0].critical_path_us == 90);
    assert(one.nodes[1].critical_path_us == 60);
    assert(serial_log.sequence[0] == 0 && serial_log.sequence[1] == 1);
    assert(serial_log.sequence[2] == 2 && serial.makespan_us == 96);
    critical_graph(&two);
    zjd_result parallel = execute(&two, &parallel_log, 2);
    assert(parallel.makespan_us == 90 && parallel.makespan_us < serial.makespan_us);
    assert(parallel_log.start[0] == 0 && parallel_log.start[1] == 30);
    assert(parallel_log.start[2] == 60 && parallel_log.finish[2] == 90);
    assert(!parallel_log.worker[0] && !parallel_log.worker[1] && !parallel_log.worker[2]);
    assert(parallel.succeeded == 9 && parallel.digest != serial.digest);
}

static void deque_semantics(void)
{
    zjd_work slots[4];
    zjd_deque deque;
    zjd_work out;
    assert(zjd_deque_init(&deque, slots, 4) == ZJD_OK);
    assert(zjd_deque_push(&deque, (zjd_work){1, 1}) == ZJD_OK);
    assert(zjd_deque_push(&deque, (zjd_work){2, 2}) == ZJD_OK);
    assert(zjd_deque_push(&deque, (zjd_work){3, 3}) == ZJD_OK);
    assert(zjd_deque_push(&deque, (zjd_work){4, 1}) == ZJD_OK);
    assert(zjd_deque_push(&deque, (zjd_work){5, 3}) == ZJD_ERR_FULL);
    assert(zjd_deque_pop(&deque, &out) == ZJD_OK && out.node == 4);
    assert(zjd_deque_steal(&deque, 1, &out) == ZJD_OK && out.node == 2);
    assert(zjd_deque_steal(&deque, 0, &out) == ZJD_OK && out.node == 1);
    assert(zjd_deque_steal(&deque, 1, &out) == ZJD_OK && out.node == 3);
    assert(zjd_deque_pop(&deque, &out) == ZJD_ERR_EMPTY);
    for (size_t i = 1; i <= 3; ++i)
        assert(zjd_deque_push(&deque, (zjd_work){i, 3}) == ZJD_OK);
    assert(zjd_deque_steal(&deque, 0, &out) == ZJD_OK && out.node == 1);
    assert(zjd_deque_pop(&deque, &out) == ZJD_OK && out.node == 3);
    assert(zjd_deque_steal(&deque, 1, &out) == ZJD_OK && out.node == 2);
    assert(zjd_deque_push(&deque, (zjd_work){7, 1}) == ZJD_OK);
    assert(zjd_deque_steal(&deque, 1, &out) == ZJD_ERR_AFFINITY);
    assert(zjd_deque_size(&deque) == 1);
    assert(zjd_deque_pop(&deque, &out) == ZJD_OK && out.node == 7);
    assert(zjd_deque_pop(&deque, NULL) == ZJD_ERR_ARGUMENT);
    assert(zjd_deque_pop(&deque, (zjd_work *)&deque) == ZJD_ERR_ARGUMENT);
    assert(zjd_deque_steal(&deque, 64, &out) == ZJD_ERR_ARGUMENT);
    assert(zjd_deque_init((zjd_deque *)slots, slots, 4) == ZJD_ERR_ARGUMENT);
}

static void failure_and_cancellation(void)
{
    fixture f;
    execution log;
    graph_init(&f);
    add(&f, 1, 4, 3, ZJD_PRIORITY_NORMAL); add(&f, 2, 3, 3, ZJD_PRIORITY_NORMAL);
    add(&f, 3, 2, 3, ZJD_PRIORITY_NORMAL); add(&f, 4, 2, 3, ZJD_PRIORITY_NORMAL);
    add(&f, 5, 1, 3, ZJD_PRIORITY_NORMAL); add(&f, 6, 1, 3, ZJD_PRIORITY_LOW);
    link(&f, 1, 2); link(&f, 1, 3); link(&f, 2, 4); link(&f, 3, 4); link(&f, 4, 5);
    assert(zjd_runtime_init(&f.runtime, &f.graph, f.workers, 1,
                            f.storage, NODES) == ZJD_OK);
    memset(&log, 0, sizeof log); log.f = &f; log.fail = true; log.fail_id = 2;
    zjd_result first;
    assert(zjd_execute(&f.runtime, observe, &log, &first) == ZJD_OK);
    assert(first.succeeded == 3 && first.failed == 1 && first.cancelled == 2);
    assert(f.nodes[3].state == ZJD_CANCELLED && f.nodes[4].state == ZJD_CANCELLED);
    assert(!f.nodes[3].remaining && !log.starts[3] && !log.starts[4]);
    execution retry;
    memset(&retry, 0, sizeof retry); retry.f = &f; retry.fail = true; retry.fail_id = 2;
    zjd_result second = replay(&f, &retry);
    assert(first.digest == second.digest && first.makespan_us == second.makespan_us);
    assert(zjd_runtime_prepare(&f.runtime) == ZJD_OK);
    assert(zjd_cancel(&f.graph, 1) == ZJD_OK);
    memset(&log, 0, sizeof log);
    log.f = &f;
    zjd_result cancelled;
    assert(zjd_execute(&f.runtime, observe, &log, &cancelled) == ZJD_OK);
    assert(cancelled.succeeded == 1 && !cancelled.failed && cancelled.cancelled == 5);
    assert(cancelled.makespan_us == 1 && log.count == 1 && log.sequence[0] == 5);
    assert(zjd_runtime_prepare(&f.runtime) == ZJD_OK);
    assert(zjd_cancel(&f.graph, 1) == ZJD_OK && zjd_cancel(&f.graph, 6) == ZJD_OK);
    zjd_result all_cancelled;
    assert(zjd_execute(&f.runtime, NULL, NULL, &all_cancelled) == ZJD_OK);
    assert(!all_cancelled.makespan_us && all_cancelled.cancelled == 6);
    assert(!all_cancelled.succeeded && all_cancelled.digest != cancelled.digest);
}

static void guards_and_cycles(void)
{
    fixture f;
    graph_init(&f);
    zjd_job valid = {1, 1, 1, ZJD_PRIORITY_NORMAL};
    assert(zjd_init(NULL, f.nodes, NODES, f.edges, EDGES, f.order, NODES) == ZJD_ERR_ARGUMENT);
    assert(zjd_add_job(NULL, &valid) == ZJD_ERR_ARGUMENT);
    assert(zjd_add_job(&f.graph, NULL) == ZJD_ERR_ARGUMENT);
    assert(zjd_add_job(&f.graph, &valid) == ZJD_OK);
    assert(zjd_add_job(&f.graph, &valid) == ZJD_ERR_DUPLICATE);
    add(&f, 2, 1, 1, ZJD_PRIORITY_NORMAL); add(&f, 3, 1, 1, ZJD_PRIORITY_NORMAL);
    zjd_job bad = {4, 0, 1, ZJD_PRIORITY_NORMAL};
    assert(zjd_add_job(&f.graph, &bad) == ZJD_ERR_ARGUMENT);
    bad.estimated_cost_us = 1; bad.worker_affinity_mask = 0;
    assert(zjd_add_job(&f.graph, &bad) == ZJD_ERR_ARGUMENT);
    bad.worker_affinity_mask = 1; bad.priority = (zjd_priority)99;
    assert(zjd_add_job(&f.graph, &bad) == ZJD_ERR_ARGUMENT);
    link(&f, 1, 2); link(&f, 2, 3);
    uint64_t before = zjd_graph_digest(&f.graph);
    assert(zjd_add_edge(&f.graph, 3, 1) == ZJD_ERR_CYCLE);
    assert(zjd_add_edge(&f.graph, 1, 1) == ZJD_ERR_CYCLE);
    assert(zjd_add_edge(&f.graph, 1, 2) == ZJD_ERR_DUPLICATE);
    assert(zjd_add_edge(&f.graph, 1, 99) == ZJD_ERR_NOT_FOUND);
    assert(f.graph.edge_count == 2 && before == zjd_graph_digest(&f.graph));
    assert(zjd_prepare(&f.graph) == ZJD_OK);
    assert(zjd_complete(&f.graph, 1, true) == ZJD_ERR_STATE);
    assert(zjd_add_job(&f.graph, &valid) == ZJD_ERR_ARGUMENT);
}

static void capacity_alias_overflow(void)
{
    zjd_node nodes[4];
    zjd_edge edges[1];
    size_t order[4];
    zjd_graph graph;
    assert(zjd_init((zjd_graph *)nodes, nodes, 4, edges, 1, order, 4) == ZJD_ERR_ARGUMENT);
    assert(zjd_init(&graph, nodes, SIZE_MAX, NULL, 0, order, SIZE_MAX) == ZJD_ERR_OVERFLOW);
    assert(zjd_init(&graph, nodes, 4, edges, 1, order, 4) == ZJD_OK);
    zjd_job job = {1, 1, 1, ZJD_PRIORITY_NORMAL};
    assert(zjd_add_job(&graph, &job) == ZJD_OK);
    job.job_id = 2; assert(zjd_add_job(&graph, &job) == ZJD_OK);
    job.job_id = 3; assert(zjd_add_job(&graph, &job) == ZJD_OK);
    assert(zjd_add_edge(&graph, 1, 2) == ZJD_OK);
    assert(zjd_add_edge(&graph, 1, 3) == ZJD_ERR_CAPACITY);
    job.job_id = 4; assert(zjd_add_job(&graph, &job) == ZJD_OK);
    job.job_id = 5; assert(zjd_add_job(&graph, &job) == ZJD_ERR_CAPACITY);
    fixture f;
    graph_init(&f);
    add(&f, 1, UINT64_MAX, 1, ZJD_PRIORITY_NORMAL);
    add(&f, 2, 1, 1, ZJD_PRIORITY_NORMAL);
    assert(zjd_add_edge(&f.graph, 1, 2) == ZJD_ERR_OVERFLOW);
    assert(!f.graph.edge_count && f.nodes[0].critical_path_us == UINT64_MAX);
    assert(zjd_runtime_init((zjd_runtime *)f.workers, &f.graph, f.workers, 1,
                            f.storage, NODES) == ZJD_ERR_ARGUMENT);
    assert(zjd_runtime_init(&f.runtime, &f.graph, f.workers, 1,
                            f.storage, 1) == ZJD_ERR_ARGUMENT);
    assert(zjd_runtime_init(&f.runtime, &f.graph, f.workers, 1,
                            f.storage, NODES) == ZJD_ERR_OVERFLOW);
    assert(zjd_execute(&f.runtime, NULL, NULL, NULL) == ZJD_ERR_ARGUMENT);
    assert(zjd_execute(&f.runtime, NULL, NULL,
                       (zjd_result *)&f.runtime) == ZJD_ERR_ARGUMENT);
    fixture affinity;
    graph_init(&affinity);
    add(&affinity, 1, 1, 4, ZJD_PRIORITY_NORMAL);
    assert(zjd_runtime_init(&affinity.runtime, &affinity.graph, affinity.workers, 1,
                            affinity.storage, NODES) == ZJD_ERR_AFFINITY);
}

int main(void)
{
    diamond_and_stages();
    critical_path_and_workers();
    deque_semantics();
    failure_and_cancellation();
    guards_and_cycles();
    capacity_alias_overflow();
    printf("zjobdag %016" PRIx64 "\n", proof_digest);
    return 0;
}
