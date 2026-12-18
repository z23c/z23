/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "scenario.h"

int main(void)
{
    struct zsv_scenario_result result;
    if (!zsv_scenario_run(&result))
        return 1;
    printf("%016" PRIx64 "\n", result.digest);
    if (result.digest != UINT64_C(0xadd9317c4385c843))
        return 2;
    return 0;
}
