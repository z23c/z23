/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zpoisson/zpoisson.h"
#include <stdio.h>

#include <inttypes.h>

int main(void)
{
    const zpoisson_config c = {.dimensions = 2, .extent = {10, 10},
        .minimum = 1, .periodic = true, .seed = 42};
    zpoisson_point points[128];
    size_t work[528];
    size_t n = zpoisson_generate(&c, points, 128, work, 528);
    if (n == SIZE_MAX) return 1;
    zpoisson_stats stats = zpoisson_check(&c, points, n);
    printf("%zu points, nearest %.6f, packing %.2f%%, digest %016" PRIx64 "\n",
           n, stats.nearest, 100 * stats.packing, stats.digest);
    return !stats.valid;
}
