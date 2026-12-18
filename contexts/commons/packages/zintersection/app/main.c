/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include <stdio.h>

#include "zintersection/zintersection.h"

int main(void)
{
    const struct zix_config cfg = {
        .control = ZIX_SIGNALIZED, .approaches = 15,
        .green_s = 2, .yellow_s = 1, .all_red_s = 1,
        .walk_s = 2, .flashing_s = 2,
    };
    const struct zix_route north = {ZIX_N, ZIX_THROUGH};
    const struct zix_route east = {ZIX_E, ZIX_THROUGH};
    static const char *const lights[] = {"red", "yellow", "green"};
    struct zix_junction j;
    if (zix_init(&j, &cfg) != ZIX_OK || zix_preempt(&j, east) != ZIX_OK) return 1;
    puts("North   East");
    for (unsigned i = 0; i < 6; ++i) {
        enum zix_indication n, e;
        if (zix_get_indication(&j, north, &n) != ZIX_OK ||
            zix_get_indication(&j, east, &e) != ZIX_OK) return 1;
        printf("%-7s %s\n", lights[n], lights[e]);
        if (zix_step(&j, 0.5, 0) != ZIX_OK) return 1;
    }
    return 0;
}
