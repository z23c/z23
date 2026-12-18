/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "../tests/scenario.h"

#include <inttypes.h>
#include <stdio.h>

int main(void)
{
    uint64_t digest;
    if (!zlayout_scenario(&digest))
        return 1;
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
