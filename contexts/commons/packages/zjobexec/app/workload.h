/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZJE_WORKLOAD_H
#define ZJE_WORKLOAD_H

#include "zjobexec/zjobexec.h"

enum { JOBS = 24, EDGES = 2 * (JOBS - 2), CAPACITY = 64 };
#define DIGEST_SEED UINT64_C(14695981039346656037)

typedef struct {
    zje_pool pool;
    zje_worker workers[ZJE_MAX_WORKERS];
    _Atomic uint32_t deques[ZJE_MAX_WORKERS * CAPACITY];
    zconc_mpmc_slot inboxes[(ZJE_MAX_WORKERS + 1) * CAPACITY];
    zje_slot slots[CAPACITY];
    struct zprof_ctx profile;
} workload_pool;

static bool open_pool(workload_pool *fixture, unsigned workers)
{
    zprof_init(&fixture->profile);
    zje_storage storage = {workers, fixture->workers, CAPACITY, fixture->deques,
                           fixture->inboxes, CAPACITY, fixture->slots, &fixture->profile};
    return zje_init(&fixture->pool, &storage) == ZJD_OK;
}

static uint64_t fold(uint64_t digest, uint64_t value)
{
    for (unsigned i = 0; i < 8; ++i) {
        digest = (digest ^ (value & 255u)) * UINT64_C(1099511628211);
        value >>= 8;
    }
    return digest;
}

static uint64_t compute(uint64_t value)
{
    for (unsigned i = 0; i < 3072; ++i) {
        value ^= value >> 27;
        value *= UINT64_C(0x2545f4914f6cdd1d);
        value ^= value >> 33;
        value += i;
    }
    return value;
}

static bool dag_compute(void *context, const zje_job_info *info, uint64_t *result)
{
    (void)context;
    const zjd_graph *graph = info->graph;
    const zjd_node *node = &graph->nodes[info->index];
    uint64_t input = node->job.job_id;
    for (size_t e = node->first_in; e != ZJD_NOT_FOUND; e = graph->edges[e].next_in)
        input = fold(input, info->results[graph->edges[e].predecessor]);
    *result = compute(input);
    return true;
}

static bool range_compute(void *context, const zje_job_info *info, uint64_t *result)
{
    (void)context;
    uint64_t value = DIGEST_SEED;
    for (size_t i = info->begin; i < info->end; ++i)
        value = fold(value, compute(i + 1));
    *result = value;
    return true;
}

static bool build_workload(zjd_graph *graph, zjd_node *nodes, zjd_edge *edges,
                           size_t *order)
{
    if (zjd_init(graph, nodes, JOBS, edges, EDGES, order, JOBS) != ZJD_OK)
        return false;
    for (size_t i = 0; i < JOBS; ++i) {
        zjd_job job = {i + 1, i + 1, UINT64_MAX, ZJD_PRIORITY_NORMAL};
        if (zjd_add_job(graph, &job) != ZJD_OK)
            return false;
    }
    for (size_t i = 2; i < JOBS; ++i) {
        if (zjd_add_edge(graph, 1, i) != ZJD_OK ||
            zjd_add_edge(graph, i, JOBS) != ZJD_OK)
            return false;
    }
    return zjd_prepare(graph) == ZJD_OK;
}

typedef struct {
    uint64_t digest;
    size_t next;
    bool valid;
} reduction;

static void reduce(void *context, size_t index, zjd_state state, const uint64_t *result)
{
    reduction *r = context;
    if (index != r->next || state != ZJD_SUCCEEDED || !result) {
        r->valid = false;
        return;
    }
    r->digest = fold(r->digest, *result);
    ++r->next;
}

static bool merge_workload(zje_batch *batch, uint64_t *digest, size_t expected)
{
    reduction r = {*digest, 0, true};
    if (zje_merge(batch, reduce, &r) != ZJD_OK || zje_release(batch) != ZJD_OK)
        return false;
    *digest = r.digest;
    return r.valid && r.next == expected;
}

static bool run_workload(unsigned workers, uint64_t *out)
{
    workload_pool fixture;
    zjd_graph graph;
    zjd_node nodes[JOBS];
    zjd_edge edges[EDGES];
    size_t order[JOBS];
    if (!build_workload(&graph, nodes, edges, order) || !open_pool(&fixture, workers))
        return false;
    zje_batch dag = {0}, range = {0};
    uint64_t dag_results[JOBS], range_results[CAPACITY];
    zje_work dag_work = {dag_compute, NULL, dag_results, JOBS};
    zje_work range_work = {range_compute, NULL, range_results, CAPACITY};
    uint64_t digest = DIGEST_SEED;
    bool ok = zje_submit_graph(&fixture.pool, &dag, dag_work, &graph) == ZJD_OK &&
              zje_parallel_for(&fixture.pool, &range, range_work, 7, 513, 13, 0) == ZJD_OK &&
              merge_workload(&dag, &digest, JOBS) && merge_workload(&range, &digest, 39);
    zje_destroy(&fixture.pool);
    *out = digest;
    return ok && fixture.profile.frame_count == 2;
}

#endif
