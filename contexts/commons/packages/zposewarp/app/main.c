/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "../tests/scenario.h"
#include <inttypes.h>
int main(void)
{
    uint64_t digest;
    int status=run_scenario(&digest);
    printf("%016" PRIx64 "\n",digest);
    return status;
}
