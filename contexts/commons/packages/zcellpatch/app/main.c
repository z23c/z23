/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "scenario.h"

#include <inttypes.h>
#include <stdio.h>

int main(void)
{
    uint64_t digest = 0;
    int line = zcp_scenario_run(&digest);
    if (line) {
        fprintf(stderr, "zcellpatch scenario failed at line %d\n", line);
        return 1;
    }
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
