/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zdistcook/zdistcook.h"

#include <inttypes.h>
#include <stdio.h>

int main(void)
{
    static zcomp_result slots[4];
    static zdc_cas cas;
    static zdc_session session;
    if (zdc_cas_init(&cas, slots, 4) != ZDC_OK ||
        zdc_session_init(&session, &cas) != ZDC_OK)
        return 1;
    const zdc_task task = {.task_id = 7, .stage_kind = ZDC_STAGE_TERRAIN,
        .source_digest = 11, .recipe_digest = 13, .toolchain_digest = 17,
        .input_bytes = 1024, .output_bytes = 512, .est_local_us = 1000};
    const zdc_worker worker = {.worker_id = 3, .max_inflight = 1, .online = true,
        .machine = {.cores = 4, .ram_mib = 4096, .is_local = true}};
    if (zdc_add_task(&session, &task) != ZDC_OK ||
        zdc_add_worker(&session, &worker) != ZDC_OK)
        return 2;
    zdc_assignment assignments[2];
    size_t count = 0;
    if (zdc_plan_batch(&session, assignments, 2, &count) != ZDC_OK || count != 1)
        return 3;
    const zdc_artifact artifact = {assignments[0].artifact_key,
        zdc_reference_output(assignments[0].artifact_key), task.est_local_us};
    if (zdc_complete_task(&session, task.task_id, &artifact) != ZDC_OK ||
        zdc_reset_stats(&session) != ZDC_OK ||
        zdc_plan_batch(&session, assignments, 2, &count) != ZDC_OK || count != 0)
        return 4;
    printf("{\"ok\":true,\"cached\":%" PRIu64 ",\"executed\":%" PRIu64
           ",\"output\":\"%016" PRIx64 "\"}\n",
           session.cached_count, session.executed_count,
           session.tasks[0].output_digest);
    return session.cached_count == 1 && session.executed_count == 0 ? 0 : 5;
}
