/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zbluenoise/zbluenoise.h"
#include <stdio.h>

int main(void)
{
    uint32_t ranks[256];
    zbn_cell work[256];
    if (!zbn_mask(16, 16, 42, ranks, 256, work, 256)) return 1;
    for (unsigned i = 0; i < 8; ++i) {
        zbn_point p;
        if (!zbn_sample(i, 0, 42, &p.x) || !zbn_sample(i, 1, 42, &p.y) ||
            !zbn_shift(p, zbn_r2(1), &p)) return 1;
        printf("pixel %u  jitter %.8f %.8f  threshold %.6f\n",
               i, p.x, p.y, (ranks[i]+0.5)/256);
    }
    return 0;
}
