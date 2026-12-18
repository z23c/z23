/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zsnowterrain/zsnowterrain.h"
#include <stdio.h>

int main(void)
{
    zst_cell cells[225];
    for (unsigned i = 0; i < 225; ++i)
        cells[i] = (zst_cell){240000, 0, 64};
    zst_grid g = {15, 15, cells};
    if (!zst_plow(g, 7, 4, 3, 11, 30, 40000) || !zst_drive(g, 7, 2, 1, 0, 14, 150))
        return 1;
    puts("Road cross section (mm)");
    for (unsigned i = 0; i < 15; ++i)
        printf("%5.0f", 1000 * zst_height(cells[105+i]));
    puts("");
    return 0;
}
