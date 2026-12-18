/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "ztonemap/ztonemap.h"
#include <stdio.h>

int main(void)
{
    ztm_rgb frame[] = {{0.18, 0.18, 0.18}, {4, 1, 0.25}, {1000, 0, 0}};
    ztm_histogram h;
    double target;
    if (!ztm_meter(frame, 3, &h) || !ztm_target(&h, 0.1, 0.95, &target)) return 1;
    double gain = ztm_adapt(1, target, 0.25);
    printf("gain %.6f, PQ at 1000 nits %.8f\n", gain, ztm_pq_oetf(1000));
    for (size_t i = 0; i < 3; ++i) {
        ztm_rgb x = {frame[i].r*gain, frame[i].g*gain, frame[i].b*gain};
        ztm_rgb a = ztm_agx(x), b = ztm_aces(x);
        printf("AgX %.5f %.5f %.5f  ACES %.5f %.5f %.5f\n",
               a.r, a.g, a.b, b.r, b.g, b.b);
    }
    return 0;
}
