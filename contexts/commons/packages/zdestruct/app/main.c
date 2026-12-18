/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include <zdestruct/zdestruct.h>

#include <inttypes.h>
#include <stdio.h>

int main(void)
{
    const double lo[] = {0, 0, 0}, hi[] = {1, 2, 1};
    const double seeds[][3] = {{0.5, 0.5, 0.5}, {0.5, 1.5, 0.5}};
    const double point[] = {0.5, 1, 0.5}, impulse[] = {0, 2, 0};
    struct zds_structure s;
    size_t broken, islands;
    if (zds_voronoi_build(&s, lo, hi, seeds, 2, 1, 1) != ZCONTRACT_OK ||
        zds_apply_impact(&s, point, impulse, 0.5, &broken, &islands) != ZCONTRACT_OK)
        return 1;
    printf("broken=%zu new_islands=%zu digest=%016" PRIx64 "\n",
           broken, islands, zds_structure_digest(&s));
    return 0;
}
