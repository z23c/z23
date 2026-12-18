/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "../tests/city_fixture.h"

#include <inttypes.h>

int main(void)
{
    uint64_t digest;
    if (!city_run(&digest))
        return 1;
    if (digest != CITY_GOLDEN_DIGEST) {
        fprintf(stderr, "city digest %016" PRIx64 " differs from golden %016" PRIx64 "\n",
                digest, CITY_GOLDEN_DIGEST);
        return 1;
    }
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
