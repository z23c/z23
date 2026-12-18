/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zbrdfmap/zbrdfmap.h"
#include <inttypes.h>
#include <stdio.h>

int main(void)
{
    zbrdfmap_dfg lut[81];
    double sky[24], mips[30];
    for (unsigned i = 0; i < 24; ++i) sky[i] = 1;
    if (!zbrdfmap_mips((zbrdfmap_cube){sky,24,2},mips,30) ||
        !zbrdfmap_lut(9,9,2048,lut,81)) return 1;
    zbrdfmap_dfg d = lut[80];
    printf("single %.6f compensated %.6f digest %016" PRIx64 "\n",
           d.a+d.b,zbrdfmap_ibl(d,1,mips[24]),zbrdfmap_digest(lut,81));
    return 0;
}
