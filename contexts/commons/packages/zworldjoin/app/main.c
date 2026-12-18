/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "scenario.h"

#include <inttypes.h>

int main(void)
{
    struct zwj_scenario_report report;
    if (!zwj_scenario_run(&report)) return 1;
    printf("join=%" PRIu32 " synchronized=%" PRIu32 " recovered=%" PRIu32 "\n",
           report.join_tick, report.synchronized_tick, report.recovered_tick);
    printf("baseline_chunks=%zu max_chunk=%zu buffered_deltas=%zu replayed=%d\n",
           report.baseline_chunks, report.max_chunk, report.buffered_deltas,
           report.replayed_inputs);
    printf("throttled=%d snap=%d handoff=%d expired_rejected=%d reconnect_slot=%zu\n",
           report.throttled, report.snapped, report.handed_off,
           report.expired_rejected, report.reconnect_slot);
    printf("%016" PRIx64 "\n", report.digest);
    return 0;
}
