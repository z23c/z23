/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "scenario.h"
#include <inttypes.h>

int main(void)
{
    uint64_t digest;
    if (!scenario_run(&digest))
        return 1;
    printf("zroadnet 3x3 scenario %016" PRIx64 "\n", digest);
    return 0;
}
