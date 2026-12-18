/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#undef NDEBUG
#include <assert.h>

#include "../app/scenario.h"
#include "zcp_validation.h"
#include "zcp_persistence.h"
#include "zcp_hardening.h"

#include <inttypes.h>
#include <stdio.h>

#define ZCP_GOLDEN_SCENARIO_DIGEST UINT64_C(0xd2f979a6d21150b9)

int main(void)
{
    uint64_t digest = 0;
    int line = zcp_scenario_run(&digest);
    if (line) {
        fprintf(stderr, "scenario failure line: %d\n", line);
        return 1;
    }
    assert(digest == ZCP_GOLDEN_SCENARIO_DIGEST);
    zcp_test_validation();
    zcp_test_persistence();
    zcp_test_hardening();
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
