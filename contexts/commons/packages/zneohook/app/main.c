/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zneohook/zneohook.h"
#include <stdio.h>

int main(void)
{
    zn_nodes rest={{{0,0,0},{1,0,0},{0,1,0},{0,0,1}}}, x=rest;
    zn_material m={10,100,200,0.3,{1,0,0}};
    double w[]={0,1,1,1};
    if (!zn_project(&rest,&x,&m,w,0.5,32)) return 1;
    printf("Fiber length after contraction %.8f\n",x.v[1].x);
    return 0;
}
