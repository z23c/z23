/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "scenario.h"

int main(void)
{
    uint64_t digest;
    const char *error = run_fixture(&digest);
    if (error) {
        fprintf(stderr, "road mesh fixture failed: %s\n", error);
        return 1;
    }
    if (digest != ZRM_GOLDEN_DIGEST) {
        fprintf(stderr, "road mesh digest mismatch: %016" PRIx64 "\n", digest);
        return 1;
    }
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
