// SPDX-License-Identifier: Apache-2.0
#include <zterrainlod/zterrainlod.h>
#include <stdio.h>

int main(void)
{
    double h[81] = {0};
    h[40] = 12;
    ztl_grid grid = {h, 81, 8, 1};
    ztl_view view = {4, 4, 2, 600, 2, .1, 100, 2, 2};
    ztl_patch patches[16];
    size_t count;
    ztl_hit hit;
    if (!ztl_select(&grid, &view, patches, 16, &count) ||
        ztl_ray(&grid, (ztl_vec){4, 30, 4}, (ztl_vec){0, -1, 0}, 30, &hit) != ZTL_HIT)
        return 1;
    printf("patches=%zu height=%.2f\n", count, 30 - hit.t);
    return hit.t != 18;
}
