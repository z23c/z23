/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zmetropolis/zmetropolis.h"
#include <inttypes.h>
#include <stdio.h>

static zm_hit window(zm_view *v, const void *context)
{
    (void)context;
    double x = zm_get(v, 0);
    return (zm_hit){x < 0.0001 ? 10000 : 0, (size_t)(4 * zm_get(v, 1))};
}

int main(void)
{
    zm_config k = {2, 4, 0.1, 1e-6, 0.25, 1, window, NULL};
    zm_chain c;
    double image[4] = {0};
    if (!zm_start(&c, &k, 42, 100000, true)) return 1;
    for (size_t i = 0; i < 50000; ++i)
        if (!zm_step(&c, image, 4)) return 1;
    printf("b=%.6f acceptance=%.6f digest=%016" PRIx64 "\n", c.b, zm_rate(&c), c.digest);
    for (size_t i = 0; i < 4; ++i)
        printf("pixel %zu %.6f\n", i, image[i] / c.steps);
    return 0;
}
