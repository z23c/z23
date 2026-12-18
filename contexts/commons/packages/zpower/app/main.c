/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zpower/zpower.h"

#include <inttypes.h>
#include <stdio.h>

int main(void)
{
    uint64_t digest = zpow_trace_fnv();

    if (digest == 0)
        return 1;
    printf("zpower fnv1a64 %016" PRIx64 "\n", digest);
    return 0;
}
