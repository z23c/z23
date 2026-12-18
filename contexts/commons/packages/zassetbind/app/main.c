/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "scenario.h"
#include <inttypes.h>

int main(void)
{
    uint64_t digest;
    if (!zab_acceptance(&digest) || digest != UINT64_C(0x9acdd7cfec97c356))
        return 1;
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
