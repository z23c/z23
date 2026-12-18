/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "../tests/fixture.h"
int main(void)
{
    uint64_t digest = fixture_run(true, true);
    printf("textured-house mock digest=%016" PRIx64 "\n", digest);
    return 0;
}
