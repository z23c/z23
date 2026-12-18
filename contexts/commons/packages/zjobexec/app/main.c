/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "workload.h"
#include <inttypes.h>
#include <stdio.h>

int main(void)
{
    uint64_t expected = 0;
    for (unsigned workers = 1; workers <= ZJE_MAX_WORKERS; workers *= 2) {
        uint64_t digest;
        if (!run_workload(workers, &digest))
            return 1;
        if (workers == 1)
            expected = digest;
        if (digest != expected)
            return 1;
    }
    printf("%016" PRIx64 "\n", expected);
    return 0;
}
