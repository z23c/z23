/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "scenario.h"

#include <inttypes.h>
#include <stdio.h>

int main(void)
{
    sculpt();
    if (bind_world())
        return 1;
    for (enum scenario_step step = START; step < STEP_COUNT; step++) {
        if (scenario_update(step))
            return 1;
    }
    printf("%u %016" PRIx64 "\n", g_stream.resident, zbs_digest(&g_stream));
    return g_stream.resident ? 0 : 1;
}
