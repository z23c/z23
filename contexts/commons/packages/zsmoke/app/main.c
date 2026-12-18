/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zsmoke/zsmoke.h"
#include <stdio.h>

int main(void)
{
    static double storage[13*13*17*13];
    zsmoke g;
    if (!zsmoke_init(&g,12,16,12,storage,sizeof storage / sizeof *storage)) return 1;
    zsmoke_options o = {.dt=0.2, .beta=1, .alpha=0.1, .confinement=0.4,
                        .ignition=1, .burn_rate=0.5, .heat_yield=4, .smoke_yield=1};
    size_t source = 6+13*(3+17*6);
    for (int k = 0; k < 12; ++k) {
        zsmoke_field(&g, ZS_TEMPERATURE)[source] = 2;
        zsmoke_field(&g, ZS_FUEL)[source] = 1;
        if (!zsmoke_step(&g,o)) return 1;
        printf("step %d  smoke %.6f  upward speed %.6f\n", k+1,
               zsmoke_field(&g, ZS_DENSITY)[source],
               zsmoke_field(&g, ZS_V)[source+13]);
    }
    return 0;
}
