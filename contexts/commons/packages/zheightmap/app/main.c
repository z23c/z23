/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zheightmap/zheightmap.h"
#include <stdio.h>

int main(void)
{
    double heights[] = {0,0,4,0,0, 0,0,4,0,0}, pyramid[7], angles[10];
    zh_grid g;
    zh_point eye = {0,10,0};
    zh_hit hit;
    bool walk;
    if (!zh_build(&g,5,2,ZH_CATMULL,heights,10,pyramid,7) ||
        !zh_horizon(&g,0,angles,10) ||
        zh_ray(&g,eye,(zh_point){0,-1,0},12,&hit) != ZH_HIT ||
        !zh_ground(&g,&eye,0.6,&walk)) return 1;
    printf("ground %.3f, drop %.3f, walkable %d, horizon %.3f, shadow %d\n",
           eye.y,hit.t,walk,angles[0],zh_shadow(angles[0],0.5));
    return 0;
}
