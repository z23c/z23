/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "scenario.h"
#include <inttypes.h>

int main(void)
{
    struct zcontract_digest digest;
    zcontract_digest_init(&digest);
    if (!run_scenarios(&digest))
        return 1;
    printf("Impact, prone and supine recovery, partial reaction passed (%016" PRIx64 ")\n",
           zcontract_digest_finish(&digest));
    return 0;
}
