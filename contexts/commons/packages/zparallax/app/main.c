/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zparallax/zparallax.h"
#include <stdio.h>

int main(void)
{
    const double heights[] = {0, .25, 1, 0, .25, 1};
    zp_map map = {heights, 3, 2, 6};
    zp_trace trace = {.scale=.5, .layers=32, .refinements=8};
    zp_hit hit;
    double visibility;
    if (zp_parallax(map, (zp_uv){.5,.5}, (zp_vec){.5,0,1}, trace, &hit) != ZP_HIT ||
        !zp_shadow(map, hit, (zp_vec){2,0,1}, trace.scale, .5, 64, &visibility))
        return 1;
    printf("uv %.6f %.6f  depth %.6f  visibility %.6f\n",
           hit.uv.u, hit.uv.v, hit.depth, visibility);
    return 0;
}
