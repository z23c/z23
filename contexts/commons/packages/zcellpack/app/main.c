/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "scenario.h"

#include <inttypes.h>
#include <stdio.h>

static int accepted(const struct zcp_scenario_result *result)
{
    return result->round_trip && result->tamper_detected &&
           result->collision_ready_before_crossing && result->hlod_before_crossing &&
           result->full_after_crossing && result->reverse_cancelled &&
           result->region_a_evicted && result->budget_ok && result->collision_first;
}

int main(void)
{
    static struct zcp_scenario_storage storage;
    struct zcp_scenario_result result;
    if (zcp_scenario_run(&storage, &result) != ZCP_OK) {
        fprintf(stderr, "scenario: %s\n", zcp_status_string(result.status));
        return 1;
    }
    printf("round_trip=%s\n", result.round_trip ? "true" : "false");
    printf("tamper_detected=%s\n", result.tamper_detected ? "true" : "false");
    printf("hlod_before_crossing=%s\n", result.hlod_before_crossing ? "true" : "false");
    printf("collision_ready_before_crossing=%s\n",
           result.collision_ready_before_crossing ? "true" : "false");
    printf("full_after_crossing=%s\n", result.full_after_crossing ? "true" : "false");
    printf("reverse_cancelled=%s\n", result.reverse_cancelled ? "true" : "false");
    printf("region_a_state=%d\n", zcp_manager_state(&storage.manager,
           (zcell_coord){0, 0, 0}));
    printf("region_a_evicted=%s\n", result.region_a_evicted ? "true" : "false");
    printf("within_budget=%s\n", result.budget_ok ? "true" : "false");
    printf("collision_first=%s\n", result.collision_first ? "true" : "false");
    printf("digest=%016" PRIx64 "\n", result.digest);
    return accepted(&result) ? 0 : 1;
}
