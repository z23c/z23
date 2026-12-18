/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zbuoyancy/zbuoyancy.h"
#include <stdio.h>

int main(void)
{
    zb_vec a = {-1,1,-1}, b = {1,1,-1}, c = {0,1,2}, keel = {0,-1,0};
    zb_triangle hull[] = {{a,b,keel},{b,c,keel},{c,a,keel}};
    zb_body body = {.density=1000, .gravity=9.81, .pressure=1, .velocity={1,0,0}};
    zb_patch patches[6];
    zb_result r;
    if (zb_evaluate(&body,hull,3,patches,6,&r) != ZB_OK) return 1;
    printf("Volume %.6f m^3, center y %.6f m, lift %.3f N, drag x %.3f N\n",
           r.volume,r.center.y,r.buoyancy.y,r.drag.x);
    return 0;
}
