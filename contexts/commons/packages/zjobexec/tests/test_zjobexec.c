/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "../app/workload.h"
#include <inttypes.h>
#include <stdio.h>
#include <time.h>

#define REQUIRE(expr) do { \
    if (!(expr)) { \
        fprintf(stderr, "line %d: %s\n", __LINE__, #expr); \
        return false; \
    } \
} while (0)

static bool reproducible(uint64_t *expected)
{
    REQUIRE(run_workload(1, expected));
    REQUIRE(*expected == UINT64_C(0x2d3cdee8eee86481));
    for (unsigned workers = 2; workers <= ZJE_MAX_WORKERS; workers *= 2) {
        uint64_t digest;
        REQUIRE(run_workload(workers, &digest));
        REQUIRE(digest == *expected);
    }
    return true;
}

static bool before_deadline(struct timespec start)
{
    struct timespec now;
    if (timespec_get(&now, TIME_UTC) != TIME_UTC)
        return false;
    int64_t ns = (int64_t)(now.tv_sec - start.tv_sec) * INT64_C(1000000000) +
                 (int64_t)(now.tv_nsec - start.tv_nsec);
    return ns < INT64_C(3000000000);
}

static bool wait_for_count(const atomic_uint *value, unsigned count)
{
    struct timespec start;
    if (timespec_get(&start, TIME_UTC) != TIME_UTC)
        return false;
    while (atomic_load(value) < count) {
        if (!before_deadline(start))
            return false;
        thrd_yield();
    }
    return true;
}

typedef struct {
    atomic_uint arrived;
    unsigned target;
} overlap_barrier;

static bool overlap_job(void *context, const zje_job_info *info, uint64_t *result)
{
    overlap_barrier *b = context;
    if (info->index == 0) {
        *result = 17;
        return info->worker == 0;
    }
    if (info->results[0] != 17)
        return false;
    atomic_fetch_add(&b->arrived, 1);
    *result = info->index;
    return wait_for_count(&b->arrived, b->target);
}

static bool make_graph(zjd_graph *graph, zjd_node *nodes, zjd_edge *edges,
                        size_t *order, const uint64_t *masks, size_t count)
{
    REQUIRE(zjd_init(graph, nodes, count, edges, count, order, count) == ZJD_OK);
    for (size_t i = 0; i < count; ++i) {
        zjd_job job = {i + 1, 1, masks[i] ? masks[i] : UINT64_MAX, ZJD_PRIORITY_NORMAL};
        REQUIRE(zjd_add_job(graph, &job) == ZJD_OK);
    }
    return true;
}

static bool overlap(unsigned workers)
{
    workload_pool fixture;
    zjd_graph graph;
    zjd_node nodes[ZJE_MAX_WORKERS + 1];
    zjd_edge edges[ZJE_MAX_WORKERS + 1];
    size_t order[ZJE_MAX_WORKERS + 1];
    uint64_t masks[ZJE_MAX_WORKERS + 1] = {0};
    size_t count = (size_t)workers + 1;
    masks[0] = 1;
    REQUIRE(make_graph(&graph, nodes, edges, order, masks, count));
    for (size_t i = 0; i < workers; ++i)
        REQUIRE(zjd_add_edge(&graph, 1, i + 2) == ZJD_OK);
    REQUIRE(zjd_prepare(&graph) == ZJD_OK);
    REQUIRE(open_pool(&fixture, workers));

    zje_batch batch = {0};
    overlap_barrier barrier = {.arrived = 0, .target = workers};
    uint64_t results[ZJE_MAX_WORKERS + 1];
    zje_report report = {0};
    zje_work work = {overlap_job, &barrier, results, count};
    bool ok = zje_submit_graph(&fixture.pool, &batch, work, &graph) == ZJD_OK &&
              zje_wait(&batch, &report) == ZJD_OK && zje_release(&batch) == ZJD_OK;
    unsigned peak = zje_peak_active(&fixture.pool);
    zje_destroy(&fixture.pool);
    REQUIRE(ok);
    REQUIRE(report.succeeded == count);
    REQUIRE(peak >= workers);

    uint64_t stolen = 0, executed = 0;
    for (unsigned i = 0; i < workers; ++i) {
        zje_worker_stats stats;
        REQUIRE(zje_get_worker_stats(&fixture.pool, i, &stats));
        stolen += stats.stolen;
        executed += stats.executed;
    }
    REQUIRE(stolen >= workers - 1 && executed == count);
    return true;
}

typedef struct {
    atomic_uint started;
    atomic_uint ran[7];
} ordering;

static bool ordered_job(void *context, const zje_job_info *info, uint64_t *result)
{
    ordering *check = context;
    atomic_fetch_add(&check->ran[info->index], 1);
    if (info->index == 0) {
        atomic_store(&check->started, 1);
        struct timespec start;
        if (timespec_get(&start, TIME_UTC) != TIME_UTC)
            return false;
        while (!atomic_load(info->cancelled) && before_deadline(start))
            thrd_yield();
        return atomic_load(info->cancelled);
    }
    if (info->index == 3)
        return false;
    if (info->worker != 2)
        return false;
    *result = 91;
    return info->index == 5 || (info->index == 6 && info->results[5] == 91);
}

static bool ordering_graph(zjd_graph *graph, zjd_node *nodes, zjd_edge *edges,
                           size_t *order)
{
    const uint64_t pinned = UINT64_C(1) << 2;
    const uint64_t masks[] = {pinned, 0, 0, 0, 0, pinned, pinned};
    REQUIRE(make_graph(graph, nodes, edges, order, masks, 7));
    REQUIRE(zjd_add_edge(graph, 1, 2) == ZJD_OK);
    REQUIRE(zjd_add_edge(graph, 2, 3) == ZJD_OK);
    REQUIRE(zjd_add_edge(graph, 4, 5) == ZJD_OK);
    REQUIRE(zjd_add_edge(graph, 6, 5) == ZJD_OK);
    REQUIRE(zjd_add_edge(graph, 6, 7) == ZJD_OK);
    REQUIRE(zjd_prepare(graph) == ZJD_OK);
    return true;
}

static bool check_ordering(zje_batch *batch, ordering *check)
{
    REQUIRE(wait_for_count(&check->started, 1));
    REQUIRE(zje_release(batch) == ZJD_ERR_STATE);
    REQUIRE(zje_cancel_job(batch, 0));
    zjd_state state;
    REQUIRE(zje_wait_job(batch, 0, &state) == ZJD_OK && state == ZJD_CANCELLED);
    REQUIRE(zje_wait_job(batch, 3, &state) == ZJD_OK && state == ZJD_FAILED);
    zje_report report;
    REQUIRE(zje_wait(batch, &report) == ZJD_OK);
    REQUIRE(report.succeeded == 2 && report.failed == 1 && report.cancelled == 4);
    const unsigned runs[] = {1, 0, 0, 1, 0, 1, 1};
    for (size_t i = 0; i < 7; ++i)
        REQUIRE(atomic_load(&check->ran[i]) == runs[i]);
    REQUIRE(zje_release(batch) == ZJD_OK);
    return true;
}

static bool affinity_and_cancellation(void)
{
    workload_pool fixture;
    zjd_graph graph;
    zjd_node nodes[7];
    zjd_edge edges[7];
    size_t order[7];
    REQUIRE(ordering_graph(&graph, nodes, edges, order));
    REQUIRE(open_pool(&fixture, 4));

    zje_batch batch = {0};
    ordering check = {0};
    uint64_t results[7];
    zje_work work = {ordered_job, &check, results, 7};
    bool ok = zje_submit_graph(&fixture.pool, &batch, work, &graph) == ZJD_OK &&
              check_ordering(&batch, &check);
    zje_destroy(&fixture.pool);
    return ok;
}

static bool fixed_value(void *context, const zje_job_info *info, uint64_t *result)
{
    (void)context;
    *result = info->end - info->begin;
    return info->worker == 0;
}

static bool reuse(const zje_work *work, zje_pool *pool, zje_batch *batch)
{
    for (unsigned i = 0; i <= 2 * CAPACITY; ++i) {
        REQUIRE(zje_submit(pool, batch, *work, i % 2) == ZJD_OK);
        REQUIRE(zje_submit(pool, batch, *work, 0) == ZJD_ERR_STATE);
        zjd_state state;
        REQUIRE(zje_wait_job(batch, 0, &state) == ZJD_OK && state == ZJD_SUCCEEDED);
        REQUIRE(work->results[0] == 1);
        REQUIRE(zje_release(batch) == ZJD_OK);
    }
    return true;
}

static bool ranges(const zje_work *work, zje_pool *pool, zje_batch *batch)
{
    REQUIRE(zje_parallel_for(pool, batch, *work, 7, 6, 0, 0) == ZJD_ERR_ARGUMENT);
    REQUIRE(zje_parallel_for(pool, batch, *work, 7, 7, 0, 0) == ZJD_OK);
    REQUIRE(zje_wait(batch, NULL) == ZJD_OK && batch->count == 0);
    REQUIRE(zje_release(batch) == ZJD_OK);
    REQUIRE(zje_parallel_for(pool, batch, *work, 0, CAPACITY + 1, 1, 0) == ZJD_ERR_CAPACITY);
    REQUIRE(zje_parallel_for(pool, batch, *work, SIZE_MAX - 100, SIZE_MAX, 0, 1) == ZJD_OK);
    zje_report report;
    REQUIRE(zje_wait(batch, &report) == ZJD_OK && report.succeeded == 4);
    uint64_t sum = 0;
    for (size_t i = 0; i < report.succeeded; ++i)
        sum += work->results[i];
    REQUIRE(sum == 100);
    REQUIRE(zje_release(batch) == ZJD_OK);
    return true;
}

static bool bounds_and_reuse(void)
{
    workload_pool fixture;
    REQUIRE(open_pool(&fixture, 1));
    uint64_t results[CAPACITY];
    zje_batch batch = {0};
    zje_work work = {fixed_value, NULL, results, CAPACITY};
    bool ok = zje_submit(&fixture.pool, &batch, work, 2) == ZJD_ERR_AFFINITY &&
              reuse(&work, &fixture.pool, &batch) && ranges(&work, &fixture.pool, &batch) &&
              zje_submit(&fixture.pool, &batch, work, 1) == ZJD_OK &&
              zje_wait(&batch, NULL) == ZJD_OK && zje_release(&batch) == ZJD_OK;
    unsigned peak = zje_peak_active(&fixture.pool);
    zje_destroy(&fixture.pool);
    REQUIRE(ok && results[0] == 1);
    REQUIRE(peak == 1);
    return true;
}

int main(void)
{
    uint64_t digest;
    if (!reproducible(&digest) || !affinity_and_cancellation() || !bounds_and_reuse())
        return 1;
    for (unsigned workers = 2; workers <= ZJE_MAX_WORKERS; workers *= 2)
        if (!overlap(workers))
            return 1;
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
