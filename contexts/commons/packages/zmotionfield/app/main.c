/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "../tests/scenarios.h"

int main(void)
{
    printf("%016" PRIx64 "\n", scenario_digest());
    return 0;
}
