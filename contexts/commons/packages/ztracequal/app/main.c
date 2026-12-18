/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "ztracequal/ztracequal.h"
#include <inttypes.h>
#include <stdio.h>

int main(void)
{
    static zrt_bvh scratch;
    ztq_report result;
    if (!ztq_qualify_all(&scratch, &result)) {
        fputs("ztracequal qualification failed\n", stderr);
        return 1;
    }
    printf("lit=%.8g shadow=%.8g peak=%.8g furnace_error=%.8g\n"
           "variance=%.8g %.8g %.8g fnv1a64=%016" PRIx64 "\n",
           result.lit, result.shadow, result.peak, result.furnace_error,
           result.variance[0], result.variance[1], result.variance[2], result.digest);
    return 0;
}
