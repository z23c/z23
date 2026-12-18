/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "../tests/interior_fixture.h"

#include <inttypes.h>

int main(void)
{
    interior fixture = {0};
    uint64_t digest;
    if (!run_interior(&fixture, &digest))
        return 1;
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
