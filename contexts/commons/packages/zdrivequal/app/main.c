/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zdrivequal/zdrivequal.h"
#include <inttypes.h>
#include <stdio.h>

int main(void)
{
    struct zdq_report r;
    if (!zdq_qualify_all(&r)) {
        fputs("Driving qualification failed. Run each scenario separately to isolate it.\n", stderr);
        return 1;
    }
    return printf("passed=%" PRIu32 " peak_speed_mps=%.9f stopping_dist_m=%.9f "
                  "slalom_err_m=%.9f direct_hits=%" PRIu32 " avoid_hits=%" PRIu32
                  " max_cam_lag_m=%.9f max_cam_jitter_m=%.9f digest=%016" PRIx64 "\n",
                  r.passed, r.peak_speed_mps, r.stopping_dist_m, r.slalom_err_m,
                  r.direct_hits, r.avoid_hits, r.max_cam_lag_m, r.max_cam_jitter_m,
                  r.digest) < 0;
}
