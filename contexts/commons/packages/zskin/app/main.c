// SPDX-License-Identifier: Apache-2.0
#include "zskin/zskin.h"
#include <inttypes.h>
#include <stdio.h>

int main(void)
{
    uint64_t value = zskn_digest();
    printf("zskn_digest=%016" PRIx64 "\n", value);
    return value == 0;
}
