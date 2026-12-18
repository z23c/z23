/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zrayshadow/zrayshadow.h"
#include <stdio.h>

int main(void)
{
    const zrayshadow_moments m = {.4, .2, .112, .0656};
    const double row[] = {2, 2, 2, 8, 8, 8};
    const zrayshadow_map map = {row, 6, 1};
    zrayshadow_point center = {1.203, -3.126};
    zrayshadow_result soft;
    double visibility, split;
    if (!zrayshadow_msm4(&m, .8, .00003, &visibility) ||
        !zrayshadow_pcss(&map, (zrayshadow_point){2.5, 0}, 4, 3, 2, &soft) ||
        !zrayshadow_split(1, 100, 2, 4, .5, &split) ||
        !zrayshadow_snap(&center, 32, 1024, &center))
        return 1;
    printf("MSM4 %.6f  PCSS %.6f  penumbra %.2f texels\n",
           visibility, soft.visibility, soft.penumbra);
    printf("split %.3f  center (%.5f, %.5f)\n", split, center.x, center.y);
    return 0;
}
