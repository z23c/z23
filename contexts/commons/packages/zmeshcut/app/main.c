/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zmeshcut/zmeshcut.h"
#include <stdio.h>

int main(void)
{
    zm_vertex o={0}, x={.p={1,0,0}}, y={.p={0,1,0}}, z={.p={0,0,1}};
    zm_triangle tetra[]={{{o,y,x}},{{o,x,z}},{{o,z,y}},{{x,y,z}}};
    zm_triangle a[12], b[12];
    zm_edge work[8];
    zm_mesh p={.faces=a,.capacity=12}, q={.faces=b,.capacity=12};
    if (zm_split(tetra,4,(zm_vec){1,1,1},0.5,&p,&q,work,8)) return 1;
    printf("Volumes %.12g and %.12g\n",p.mass.volume,q.mass.volume);
    printf("Centroidal Ixx %.12g and %.12g\n",p.mass.inertia[0][0],q.mass.inertia[0][0]);
    return 0;
}
