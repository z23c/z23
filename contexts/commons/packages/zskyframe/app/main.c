/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "../tests/scenario.h"

#include <inttypes.h>

int main(void)
{
    struct zcontract_digest digest;
    if (!scenario(&digest))
        return 1;
    printf("%016" PRIx64 "\n", zcontract_digest_finish(&digest));
    return 0;
}
