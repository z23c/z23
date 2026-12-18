/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zhydro/zhydro.h"
#include <stdio.h>

int main(void)
{
    zhydro_cell lake[256] = {0}, scratch[512];
    zhydro_grid basin = {16,16,1,1,9.81,0.02,lake,scratch,256,512};
    for (size_t i = 0; i < 256; ++i) lake[i].h = 2;
    if (!zhydro_wake(&basin, 135, 136, 0.25, 1, 0)) return 1;
    double time = 0;
    for (int i = 0; i < 20; ++i) {
        double dt = zhydro_step(&basin, 0.1);
        if (!dt) return 1;
        time += dt;
        printf("%.6f s  crest station depth %.9f m\n", time, lake[136].h);
    }
    return 0;
}
