/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "../tests/scenario.h"
#include <inttypes.h>

int main(void)
{
    uint64_t digest;
    if (!run_scenario(&digest))
        return 1;
    printf("Translate, pivot rotation, planar cancel, scale and validation passed.\n");
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
