/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "scenario.h"
#include <inttypes.h>
int main(void)
{
    const uint64_t golden = UINT64_C(0xef0a1e4ce7eebb3d);
    uint64_t digest;
    int status = run_scenario(&digest);
    if (digest != golden) {
        fprintf(stderr, "FAIL: scenario digest %016" PRIx64 ", expected %016" PRIx64 "\n",
                digest, golden);
        return 1;
    }
    printf("%016" PRIx64 "\n", digest);
    return status;
}
