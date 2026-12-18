/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zwindfield/zwindfield.h"
#include <stdio.h>

int main(void)
{
    zw_wall terrain = {{0}, {0,0,1}, 2};
    zw_gust gust = {0};
    for (int i = 0; i < 5; ++i) {
        zw_vec p = {0.2,0.3,0.5+i}, eddy, wake;
        double mean, impulse = i == 0 ? 1 : 0;
        if (!zw_curl(p,i*0.1,42,terrain,&eddy) ||
            !zw_log_wind(p.z,0.1,0.3,0.41,&mean) ||
            !zw_ring(p,(zw_vec){0,0,6},(zw_vec){0,0,1},2,-8,0.2,64,&wake) ||
            !zw_step(&gust,ZW_DRYDEN,0.1,10,20,0.5,&impulse,1)) return 1;
        printf("z=%.1f wind=(%.5f, %.5f, %.5f)\n",p.z,
               mean+eddy.x+wake.x+gust.value,eddy.y+wake.y,eddy.z+wake.z);
    }
    return 0;
}
