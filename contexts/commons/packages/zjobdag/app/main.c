/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zjobdag/zjobdag.h"
#include <inttypes.h>
#include <stdio.h>

static bool show(void *context, const zjd_info *info)
{
    (void)context;
    printf("job=%" PRIu64 " worker=%zu start=%" PRIu64 " cost=%" PRIu64
           " path=%" PRIu64 "\n", info->job_id, info->worker,
           info->start_us, info->estimated_cost_us, info->critical_path_us);
    return true;
}

int main(void)
{
    enum { JOB_COUNT = 6, EDGE_COUNT = 6, WORKER_COUNT = 2 };
    zjd_node nodes[JOB_COUNT];
    zjd_edge edges[EDGE_COUNT];
    size_t order[JOB_COUNT];
    zjd_worker workers[WORKER_COUNT];
    zjd_work storage[WORKER_COUNT * JOB_COUNT];
    zjd_graph graph;
    zjd_runtime runtime;
    zjd_result result;
    const zjd_job jobs[JOB_COUNT] = {
        {1, 8, 3, ZJD_PRIORITY_NORMAL}, {2, 4, 1, ZJD_PRIORITY_HIGH},
        {3, 3, 2, ZJD_PRIORITY_NORMAL}, {4, 2, 3, ZJD_PRIORITY_NORMAL},
        {5, 5, 3, ZJD_PRIORITY_URGENT}, {6, 1, 3, ZJD_PRIORITY_LOW}
    };
    const uint64_t links[EDGE_COUNT][2] = {
        {1, 2}, {1, 3}, {2, 4}, {3, 4}, {4, 5}, {1, 6}
    };
    if (zjd_init(&graph, nodes, JOB_COUNT, edges, EDGE_COUNT,
                 order, JOB_COUNT) != ZJD_OK)
        return 1;
    for (size_t i = 0; i < JOB_COUNT; ++i)
        if (zjd_add_job(&graph, &jobs[i]) != ZJD_OK)
            return 1;
    for (size_t i = 0; i < EDGE_COUNT; ++i)
        if (zjd_add_edge(&graph, links[i][0], links[i][1]) != ZJD_OK)
            return 1;
    if (zjd_runtime_init(&runtime, &graph, workers, WORKER_COUNT,
                         storage, JOB_COUNT) != ZJD_OK)
        return 1;
    if (zjd_execute(&runtime, show, NULL, &result) != ZJD_OK)
        return 1;
    printf("makespan=%" PRIu64 " succeeded=%zu failed=%zu cancelled=%zu"
           " digest=%016" PRIx64 "\n", result.makespan_us, result.succeeded,
           result.failed, result.cancelled, result.digest);
    return 0;
}
