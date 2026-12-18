/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zhairphys/zhairphys.h"
#include <stdio.h>

int main(void)
{
    zh_vec x[] = {{0},{1,0,0},{2,0,0},{3,0,0}};
    zh_rod r;
    zh_result s;
    if (!zh_init(&r,x,4,2,1,1)) return 1;
    r.node[0].pinned = r.node[1].pinned = true;
    r.edge[0].locked = true;
    r.edge[2].theta = 0.5;
    zh_step_config c = {.dt=0.01,.gravity={0,-1,0},.wind={0,0,1},
                        .drag=0.2,.damping=1,.iterations=12};
    for (int i=0; i<100; ++i)
        if (!zh_step(&r,&c)) return 1;
    if (!zh_evaluate(&r,&s)) return 1;
    printf("Tip height %.6f, bending %.6f, twist %.6f\n",
           r.node[3].x.y,s.bending,s.twisting);
    return 0;
}
