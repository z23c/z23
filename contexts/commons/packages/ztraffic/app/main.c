/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 *
 * Demo: a short platoon meets a signal, queues, and leaves on green.
 */
#include "ztraffic/ztraffic.h"

#include <inttypes.h>
#include <stdio.h>

int main(void)
{
    const struct ztrf_idm_params p = { 15.0, 1.5, 2.0, 8.0, 2.0, 1.5 };
    const struct ztrf_signal_cfg cfg = { 20.0, 4.0, 2.0 };
    struct ztrf_car cars[6];
    struct ztrf_signal sig;
    uint64_t digest = 0u;
    uint32_t clamps = 0u;
    int rc = ztrf_signal_init(&sig, &cfg);

    for (int i = 0; i < 6; ++i)
        cars[i] = (struct ztrf_car){ -120.0 - 30.0 * i, 13.0, 4.5 };
    for (int step = 0; step < 900 && rc == ZTRF_OK; ++step) {
        struct ztrf_gate gate;
        struct ztrf_report report = { 0 };

        /* East-west approach: red first, green after 26 s. */
        rc = ztrf_gate_from_signal(&sig, NULL, ZTRF_EW, 0.0, 0, &gate);
        if (rc == ZTRF_OK)
            rc = ztrf_lane_step(&p, cars, 6u, &gate, 0.1, &report);
        if (rc == ZTRF_OK)
            rc = ztrf_signal_step(&sig, 0.1);
        clamps += report.clamps;
        if (rc == ZTRF_OK && step % 100 == 0)
            printf("t=%5.1f light=%u lead=%8.2f tail=%8.2f\n", step * 0.1,
                   (unsigned)gate.light, cars[0].pos, cars[5].pos);
    }
    if (rc == ZTRF_OK)
        rc = ztrf_digest(cars, 6u, &sig, &digest);
    printf("rc=%d clamps=%u digest=%016" PRIx64 "\n", rc, (unsigned)clamps,
           digest);
    return rc == ZTRF_OK ? 0 : 1;
}
