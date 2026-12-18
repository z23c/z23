/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "scenario.h"

#include <inttypes.h>

int main(void)
{
    struct zcontract_digest digest;
    if (!scenario(&digest))
        return 1;
    uint64_t value = zcontract_digest_finish(&digest);
    if (value != UINT64_C(0x3424cb4001217baa))
        return 1;
    printf("%016" PRIx64 "\n", value);
    return 0;
}
