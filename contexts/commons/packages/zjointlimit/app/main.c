/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "scenario.h"

#include <inttypes.h>
#include <stdio.h>

int main(void)
{
    rig_result result;
    if (!run_rig(&result)) {
        fputs("Humanoid projection failed\n", stderr);
        return 1;
    }
    printf("%d movable joints, %d poses, max violation %.9g rad, "
           "max change %.9g rad, squared changes %.9g rad^2, digest %016" PRIx64 "\n",
           RIG_MOVABLE, RIG_FRAMES, result.violation, result.delta, result.energy,
           result.digest);
    return 0;
}
