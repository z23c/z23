/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zraygrid/zraygrid.h"
#include <stdio.h>

int main(void)
{
    uint8_t cells[16] = {[13] = 1}, bricks[4];
    zr_grid grid = {{16,1,1}, cells, sizeof cells, bricks, sizeof bricks};
    zr_ray ray = {{-2,0.5,0.5}, {1,0,0}, 20};
    zr_hit hit;
    if (!zr_build(&grid) || zr_cast(&grid, &ray, true, &hit) != ZR_HIT) return 1;
    printf("cell (%u,%u,%u) t=%g normal (%g,%g,%g) steps=%llu\n",
           (unsigned)hit.cell[0], (unsigned)hit.cell[1], (unsigned)hit.cell[2],
           hit.t, hit.normal[0], hit.normal[1], hit.normal[2],
           (unsigned long long)hit.steps);
    return 0;
}
