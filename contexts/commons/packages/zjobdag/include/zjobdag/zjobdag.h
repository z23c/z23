/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZJOBDAG_H
#define ZJOBDAG_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define ZJD_NOT_FOUND ((size_t)-1)
#define ZJD_MAX_WORKERS 64u

typedef enum {
    ZJD_OK = 0,
    ZJD_ERR_ARGUMENT,
    ZJD_ERR_CAPACITY,
    ZJD_ERR_NOT_FOUND,
    ZJD_ERR_DUPLICATE,
    ZJD_ERR_CYCLE,
    ZJD_ERR_OVERFLOW,
    ZJD_ERR_STATE,
    ZJD_ERR_EMPTY,
    ZJD_ERR_FULL,
    ZJD_ERR_AFFINITY
} zjd_status;

typedef enum {
    ZJD_PRIORITY_LOW = 0,
    ZJD_PRIORITY_NORMAL,
    ZJD_PRIORITY_HIGH,
    ZJD_PRIORITY_URGENT
} zjd_priority;

typedef enum {
    ZJD_PENDING = 0,
    ZJD_READY,
    ZJD_QUEUED,
    ZJD_RUNNING,
    ZJD_SUCCEEDED,
    ZJD_FAILED,
    ZJD_CANCELLED
} zjd_state;

typedef struct {
    uint64_t job_id;
    uint64_t estimated_cost_us;
    uint64_t worker_affinity_mask;
    zjd_priority priority;
} zjd_job;

typedef struct {
    size_t node;
    uint64_t worker_affinity_mask;
} zjd_work;

typedef struct {
    zjd_work *slots;
    size_t capacity;
    size_t top;
    size_t length;
    uint32_t marker;
} zjd_deque;

typedef struct {
    zjd_job job;
    uint64_t critical_path_us;
    zjd_state state;
    size_t first_in;
    size_t first_out;
    size_t last_in;
    size_t last_out;
    size_t fanin;
    size_t fanout;
    size_t remaining;
    size_t visit;
    bool digest_logged;
} zjd_node;

typedef struct {
    size_t predecessor;
    size_t successor;
    size_t next_in;
    size_t next_out;
} zjd_edge;

typedef struct {
    zjd_node *nodes;
    zjd_edge *edges;
    size_t *order;
    size_t node_capacity;
    size_t edge_capacity;
    size_t order_capacity;
    size_t node_count;
    size_t edge_count;
    bool sealed;
    uint32_t marker;
} zjd_graph;

typedef struct {
    zjd_deque queue;
    size_t current;
    uint64_t finish_us;
    bool running;
    bool succeed;
} zjd_worker;

typedef struct {
    zjd_graph *graph;
    zjd_worker *workers;
    zjd_work *storage;
    size_t worker_count;
    size_t queue_capacity;
    uint64_t now_us;
    uint64_t digest;
    bool started;
    uint32_t marker;
} zjd_runtime;

typedef struct {
    uint64_t job_id;
    uint64_t critical_path_us;
    uint64_t start_us;
    uint64_t estimated_cost_us;
    size_t node;
    size_t worker;
} zjd_info;

typedef bool (*zjd_callback)(void *context, const zjd_info *info);

typedef struct {
    uint64_t makespan_us;
    uint64_t digest;
    size_t succeeded;
    size_t failed;
    size_t cancelled;
} zjd_result;

zjd_status zjd_init(zjd_graph *graph, zjd_node *nodes, size_t node_capacity,
                    zjd_edge *edges, size_t edge_capacity,
                    size_t *order, size_t order_capacity);
zjd_status zjd_add_job(zjd_graph *graph, const zjd_job *job);
zjd_status zjd_add_edge(zjd_graph *graph, uint64_t predecessor_id,
                        uint64_t successor_id);
size_t zjd_find(const zjd_graph *graph, uint64_t job_id);
zjd_status zjd_prepare(zjd_graph *graph);
zjd_status zjd_complete(zjd_graph *graph, uint64_t job_id, bool succeeded);
zjd_status zjd_cancel(zjd_graph *graph, uint64_t job_id);
uint64_t zjd_graph_digest(const zjd_graph *graph);

zjd_status zjd_deque_init(zjd_deque *deque, zjd_work *slots, size_t capacity);
zjd_status zjd_deque_push(zjd_deque *deque, zjd_work work);
zjd_status zjd_deque_pop(zjd_deque *deque, zjd_work *work);
zjd_status zjd_deque_steal(zjd_deque *deque, size_t worker, zjd_work *work);
size_t zjd_deque_size(const zjd_deque *deque);

zjd_status zjd_runtime_init(zjd_runtime *runtime, zjd_graph *graph,
                            zjd_worker *workers, size_t worker_count,
                            zjd_work *storage, size_t queue_capacity);
zjd_status zjd_runtime_prepare(zjd_runtime *runtime);
zjd_status zjd_execute(zjd_runtime *runtime, zjd_callback callback,
                       void *context, zjd_result *result);

#endif
