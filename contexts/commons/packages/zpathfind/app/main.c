/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zpathfind/zpathfind.h"
#include <stdio.h>

int main(void)
{
    unsigned char walls[48] = {0};
    for (size_t i = 3; i < 32; i += 8) walls[i] = 1;
    zp_grid g = {8,6,walls};
    zp_node scratch[48];
    zp_flow field[48];
    size_t path[48], goal = 23;
    size_t n = zp_search(g,0,goal,ZP_THETA,scratch,48,path,48);
    if (!n || !zp_integrate(g,&goal,1,field,48)) return 1;
    printf("Distance %.6f through",zp_length(g,path,n));
    for (size_t i = 0; i < n; ++i)
        printf(" (%zu,%zu)",path[i]%g.width,path[i]/g.width);
    zp_point v;
    if (!zp_steer(g,field,48,(zp_point){0.25,0.25},&v)) return 1;
    printf("\nInitial heading (%.3f,%.3f)\n",v.x,v.y);
    zp_portal gate = {{3,5},{3,4}};
    zp_point line[3];
    size_t used = zp_funnel((zp_point){0,0},(zp_point){7,2},&gate,1,line,3);
    printf("Pulled corridor has %zu vertices\n",used);
    return used != 3;
}
