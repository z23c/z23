/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZJOBEXEC_H
#define ZJOBEXEC_H

#include "zconc/zconc.h"
#include "zjobdag/zjobdag.h"
#include "zprofile/zprofile.h"
#include <threads.h>

#define ZJE_MAX_WORKERS 32u

typedef struct zje_pool zje_pool;
typedef struct zje_batch zje_batch;

typedef struct {
    size_t index, begin, end;
    unsigned worker;
    const zjd_graph *graph;
    const uint64_t *results;
    const atomic_bool *cancelled;
} zje_job_info;

/* A callback writes its own result. During the callback, the shared results
 * array may be read only at its own index and at direct DAG predecessors.
 * Callbacks must never block on work in this pool. */
typedef bool (*zje_job_fn)(void *context, const zje_job_info *info,
                           uint64_t *result);
typedef void (*zje_merge_fn)(void *context, size_t index, zjd_state state,
                             const uint64_t *result);

typedef struct {
    zje_job_fn run;
    void *context;
    uint64_t *results;   /* dedicated to this batch through release */
    size_t result_capacity;
} zje_work;

typedef struct {
    size_t succeeded, failed, cancelled;
    uint64_t elapsed_ns;
} zje_report;

typedef struct {
    uint64_t executed, stolen;
} zje_worker_stats;

/* Caller-owned implementation storage. Do not copy or move live objects. */
typedef struct {
    _Atomic uint64_t top, bottom;
    _Atomic uint32_t *items;
    uint32_t mask;
} zje_deque;

typedef struct {
    thrd_t thread;
    zje_pool *pool;
    unsigned id;
    zje_deque deque;
    zconc_mpmc inbox;
    _Atomic uint64_t executed, stolen;
} zje_worker;

typedef struct {
    zje_batch *batch;
    size_t begin, end;
    uint64_t affinity;
    _Atomic size_t predecessors;
    atomic_bool cancelled;
    zjd_state state;
} zje_slot;

typedef struct {
    unsigned worker_count;
    zje_worker *workers;        /* worker_count entries */
    uint32_t queue_capacity;    /* power of two, at least max(2, slot_count) */
    _Atomic uint32_t *deques;   /* worker_count * queue_capacity entries */
    zconc_mpmc_slot *inboxes;   /* (worker_count + 1) * queue_capacity entries */
    uint32_t slot_count;
    zje_slot *slots;            /* slot_count entries */
    struct zprof_ctx *profile;  /* optional, initialized and dedicated to pool */
} zje_storage;

struct zje_pool {
    zje_storage storage;
    zconc_mpmc ingress;
    mtx_t lock;
    cnd_t work_ready, changed;
    size_t outstanding;
    bool stopping;
    atomic_uint active, peak;
};

/* Initialize to {0} before first submission. Keep the batch, graph and result
 * buffer through release, and the callback context through completion.
 * Synchronize submission and release with any other users of this batch. */
struct zje_batch {
    zje_pool *pool;
    const zjd_graph *graph;
    zje_work work;
    size_t first, count, remaining;
    uint64_t started;
    zje_report report;
};

zjd_status zje_init(zje_pool *pool, const zje_storage *storage);
/* Drain pending work and join workers. External API calls must have ended.
 * Only worker statistics remain readable after destruction. */
void zje_destroy(zje_pool *pool);

zjd_status zje_submit(zje_pool *pool, zje_batch *batch, zje_work work,
                      uint64_t affinity);
/* The graph must be sealed by zjd_prepare and stay immutable through release.
 * Use UINT64_MAX for unrestricted nodes when building a zjobdag graph. */
zjd_status zje_submit_graph(zje_pool *pool, zje_batch *batch, zje_work work,
                            const zjd_graph *graph);
/* A zero grain targets up to four chunks per worker, bounded by slot_count. */
zjd_status zje_parallel_for(zje_pool *pool, zje_batch *batch, zje_work work,
                            size_t begin, size_t end, size_t grain,
                            uint64_t affinity);

/* Cancellation wins until the job reaches a terminal state. Running callbacks
 * can poll info->cancelled. Dependents are cancelled after their inputs settle. */
bool zje_cancel_job(zje_batch *batch, size_t index);
bool zje_cancel(zje_batch *batch);
zjd_status zje_wait_job(zje_batch *batch, size_t index, zjd_state *state);
zjd_status zje_wait(zje_batch *batch, zje_report *report);
/* Visits all slots in index order. Failed and cancelled results are passed as NULL. */
zjd_status zje_merge(zje_batch *batch, zje_merge_fn visit, void *context);
/* After all other users of the batch have finished. Refuses unfinished work. */
zjd_status zje_release(zje_batch *batch);

unsigned zje_peak_active(const zje_pool *pool);
bool zje_get_worker_stats(const zje_pool *pool, unsigned worker,
                          zje_worker_stats *stats);

#endif
