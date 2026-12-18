/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zroadterrain/zroadterrain.h"

#include <stdio.h>

int main(void)
{
    const double terrain[] = {2, 2, 2, 0, 0, 0, -3, -3, -3};
    const struct zcontract_vec3d alignment[] = {{0, 0, 1}, {2, 0, 1}};
    zrt_grid grid = {terrain, 9, 3, 3, 1.0};
    zrt_options options = {0.08, 8.0, 6.0, 1.0, 0.0, 1.0};
    zrt_segment segment;
    zrt_earthwork total;
    double graded[9];
    uint8_t mask[9];
    if (zrt_solve_profile(grid, alignment, 2, options, &segment, 1, &total) != ZCONTRACT_OK ||
        zrt_conform_terrain(grid, alignment, 2, options, &segment, 1,
                           graded, 9, mask, 9) != ZCONTRACT_OK) {
        fputs("Road grading failed.\n", stderr);
        return 1;
    }
    printf("Cut %.3f m3, fill %.3f m3, centre elevation %.3f m, surface %u\n",
           total.cut_m3, total.fill_m3, graded[4], (unsigned)mask[4]);
    return total.cut_m3 != 6.0 || total.fill_m3 != 9.0 || mask[4] != ZRT_ROADBED;
}
