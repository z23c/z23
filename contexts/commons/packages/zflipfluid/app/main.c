/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zflipfluid/zflipfluid.h"
#include <inttypes.h>
#include <stdio.h>

int main(void)
{
    zff_node nodes[64];
    zff_grid g = {2, {8,8}, 1, nodes, 64};
    zff_particle p[] = {
        {.mass=1, .x={3,3}, .v={0,-1}, .c={{0,-1},{1,0}}},
        {.mass=1, .x={5,3}, .v={0,1}, .c={{0,-1},{1,0}}}
    };
    zff_stats s;
    if (!zff_p2g(g,p,2) || !zff_g2p(g,p,2,0,1) ||
        !zff_advect(g,p,2,0.1) || !zff_measure(g,p,2,&s)) return 1;
    printf("angular_z=%.12g energy=%.12g digest=%016" PRIx64 "\n",
           s.angular[2], s.energy, s.digest);
    return 0;
}
