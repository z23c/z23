/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "scenario.h"

#include <inttypes.h>
#include <stdio.h>

int main(void)
{
    uint64_t digest;
    int result = run_scenario(&digest);
    if (result)
        return result;
    printf("zgameevent digest %016" PRIx64 "\n", digest);
    return 0;
}
