/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zgiddgi/zgiddgi.h"
#include <stdio.h>

int main(void)
{
    zgi_probe probes[8];
    zgi_grid grid;
    zgi_ray rays[64];
    zgi_vec center = {0.5,0.5,0.5}, up = {0,1,0}, light = {1,0.7,0.3};
    if (!zgi_init(&grid,probes,8,2,2,2,(zgi_vec){0},1)) return 1;
    for (int frame = 0; frame < 24; ++frame) {
        zgi_vec incoming;
        if (!zgi_feedback(&grid,center,up,light,0.5,&incoming)) return 1;
        for (int j = 0; j < 64; ++j) rays[j] = (zgi_ray){incoming,2,false};
        for (size_t i = 0; i < grid.count; ++i)
            if (!zgi_update(&grid,i,rays,64,0.25)) return 1;
    }
    zgi_vec e;
    if (!zgi_sample(&grid,center,up,&e)) return 1;
    printf("Center irradiance %.6f %.6f %.6f\n",e.x,e.y,e.z);
    return 0;
}
