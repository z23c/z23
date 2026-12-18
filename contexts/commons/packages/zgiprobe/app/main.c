/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zgiprobe/zgiprobe.h"
#include <stdio.h>

int main(void)
{
    zgi_brick pool[9];
    zgi_grid grid;
    if (!zgi_init(&grid,pool,9,3,1)) return 1;
    for (unsigned x = 3; x <= 4; ++x)
        for (unsigned y = 3; y <= 4; ++y)
            if (!zgi_set(&grid,x,y,7,(zgi_rgba){8,4,2,1})) return 1;
    if (!zgi_build(&grid)) return 1;
    zgi_vec p = {4,4,1}, n = {0,0,1};
    zgi_result a = zgi_diffuse(&grid,p,n,12);
    zgi_result b = zgi_specular(&grid,p,n,n,0.08,12);
    if (!a.valid || !b.valid) return 1;
    printf("diffuse %.5f %.5f %.5f  glossy %.5f %.5f %.5f  occlusion %.5f\n",
           a.light.r,a.light.g,a.light.b,b.light.r,b.light.g,b.light.b,a.ao);
    return 0;
}
