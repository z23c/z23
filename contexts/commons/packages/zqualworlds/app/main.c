// SPDX-License-Identifier: Apache-2.0
#include "zqualworlds/zqualworlds.h"
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

static int playable(void)
{
    int failed = 0;
    for (int w = 0; w < ZQW_WORLD_COUNT; ++w) {
        struct zqw_profile p;
        struct zqw_live_report r;
        if (!zqw_describe(w, &p) || !zqw_run_playable_world(w, &r)) {
            fprintf(stderr, "Invalid playable qualification input for world %d\n", w);
            return 1;
        }
        printf("%s %s faults=%03x travel=%.2f m stationary=%.3f p95=%.0f us p99=%.0f us digest=%016" PRIx64 "\n",
               p.name, r.passed ? "PASS" : "FAIL", r.fault_mask, r.total_travel_m,
               r.stationary_ratio, r.p95_us, r.p99_us, r.digest);
        failed |= !r.passed;
    }
    return failed;
}

int main(int argc, char **argv)
{
    if (argc == 2 && strcmp(argv[1], "--playable") == 0) return playable();
    int failed = 0;
    for (int w = 0; w < ZQW_WORLD_COUNT; ++w) {
        struct zqw_profile p;
        struct zqw_report r;
        if (!zqw_describe(w, &p) || !zqw_run(w, &r)) {
            fprintf(stderr, "Invalid qualification input for world %d\n", w);
            return 1;
        }
        printf("%s %s faults=%02x digest=%016" PRIx64 "\n",
               p.name, r.faults ? "FAIL" : "PASS", r.faults, zqw_digest(&r));
        failed |= r.faults != 0;
    }
    return failed;
}
