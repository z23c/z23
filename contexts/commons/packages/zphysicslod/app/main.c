/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "../tests/scenario.h"
#include <inttypes.h>

int main(void)
{
    scenario_report report;
    if (!run_scenario(&report))
        return 1;
    printf("%d dynamic bodies (%d stacked crates, %d movers, %d distant props)\n",
           body_count, stack_count, moving_count, prop_count);
    printf("Whole stack asleep at tick %u. Awake work %" PRIu64
           ", sleep work %" PRIu64 " at tick %u.\n",
           report.sleep_tick, report.awake_work, report.idle_work, report.idle_tick);
    printf("Bottom impulse woke the stack immediately. Top rose %.6f after %u ticks.\n",
           report.top_rise, report.reaction_tick);
    printf("Promotion preserved position, velocity and shape through boundary jitter.\n");
    printf("Under RED pressure, full-tier bodies %zu -> %zu and work %" PRIu64
           " -> %" PRIu64 ". Hero remained full.\n",
           report.green_full, report.red_full, report.green_work, report.red_work);
    printf("Digest %016" PRIx64 "\n", report.digest);
    return 0;
}
