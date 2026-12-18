/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "../tests/scenario.h"

int main(void)
{
    struct zsv_scenario_result result;
    if (!zsv_scenario_run(&result))
        return 1;
    printf("clean errors=%" PRIu64 " warnings=%" PRIu64 " valid=%d\n",
           result.clean.total_errors, result.clean.total_warnings,
           result.clean.valid);
    printf("defective errors=%" PRIu64 " warnings=%" PRIu64 " valid=%d\n",
           result.defective.total_errors, result.defective.total_warnings,
           result.defective.valid);
    printf("truncated=%d total_errors=%" PRIu64 " returned=%zu\n",
           result.truncated.truncated, result.truncated.total_errors,
           result.truncated.returned_issues);
    printf("repaired errors=%" PRIu64 " warnings=%" PRIu64 " valid=%d\n",
           result.repaired.total_errors, result.repaired.total_warnings,
           result.repaired.valid);
    printf("golden=%016" PRIx64 "\n", result.digest);
    return 0;
}
