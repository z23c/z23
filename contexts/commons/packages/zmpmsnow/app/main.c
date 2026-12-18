/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zmpmsnow/zmpmsnow.h"
#include <stdio.h>

int main(void)
{
    zmp_node grid[20*20];
    zmp_particle block[16];
    zmp_config q = zmp_defaults(2,20,ZMP_SNOW);
    q.dt = 0.002;
    for (int i = 0; i < 16; ++i) {
        block[i] = zmp_rest();
        block[i].mass = block[i].volume = 0.25;
        block[i].x[0] = 9+0.5*(i%4);
        block[i].x[1] = 6+0.5*(i/4);
        block[i].v[1] = -3;
    }
    puts("time,height,plastic_volume_ratio");
    for (int k = 1; k <= 400; ++k) {
        if (!zmp_step(&q,block,16,grid,400)) {
            fprintf(stderr,"Step %d failed\n",k);
            return 1;
        }
        if (k%40 == 0)
            printf("%.3f,%.6f,%.6f\n",k*q.dt,block[0].x[1],block[0].jp);
    }
    return 0;
}
