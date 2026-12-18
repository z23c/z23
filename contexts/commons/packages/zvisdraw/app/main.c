/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "../tests/scene.h"

#include <inttypes.h>
#include <stdio.h>

int main(void)
{
    static scene fixture;
    zvisdraw_stats stats;
    uint64_t digest = run_scene(&fixture, true, &stats);
    printf("candidates=%" PRIu32 " visible=%" PRIu32 " batches=%" PRIu32
           " reduction=%.1f%% digest=%016" PRIx64 "\n",
           stats.total, stats.emitted, stats.draw_calls, 100 * stats.reduction, digest);
    return 0;
}
