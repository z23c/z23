/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zfluidsurf/zfluidsurf.h"
#include <stdio.h>

int main(void)
{
    zfs_point p[25];
    zfs_kernel kernels[25];
    zfs_sample samples[9];
    for (int i = 0; i < 25; ++i)
        p[i] = (zfs_point){{(i%5-2)*0.5, 0, (i/5-2)*0.5}};
    zfs_grid grid = {{{0,0,0}}, {1,9,1}, 0.05, 0.8, 0.15};
    if (!zfs_fit(p, 25, 1, 0.5, 4, kernels, 25) ||
        !zfs_raster(kernels, 25, grid, samples, 9)) return 1;
    puts("height  density  distance");
    for (int i = 0; i < 9; ++i)
        printf("%.2f  %8.4f  %8.4f\n", i*grid.step, samples[i].field, samples[i].distance);
    return 0;
}
