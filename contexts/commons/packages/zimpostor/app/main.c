/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "scenarios.h"
#include <inttypes.h>
#include <stdio.h>

int main(void)
{
    printf("Mapping, atlas relighting, billboard handoff and input validation passed.\n"
           "Atlas digest %016" PRIx64 "\n", run_scenarios());
    return 0;
}
