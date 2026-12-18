/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zclothfem/zclothfem.h"
#include <stdio.h>

int main(void)
{
    zcf_node nodes[3]={
        {.mass=1}, {.mass=1,.x={1,0,0}},
        {.mass=0.01,.x={0,-1,0},.S=ZCF_IDENTITY}
    };
    zcf_face face={{0,1,2},{{0,0},{1,0},{0,1}},10000,5000,2000};
    zcf_work work[3];
    zcf_mesh mesh={nodes,3,&face,1,NULL,0,work};
    zcf_step step={.dt=1.0/30,.gravity={0,-9.81,0},.iterations=20};
    for (int i=0; i<60; ++i)
        if (!zclothfem_step(&mesh,step)) return 1;
    printf("weft extension %.9f m\n",-nodes[2].x.y-1);
    return 0;
}
