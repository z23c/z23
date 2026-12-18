/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zshellfem/zshellfem.h"
#include <stdio.h>

int main(void)
{
    zsf_node panel[]={
        {{0,0,0},{0,0,0}}, {{1,0,0},{1,0,0}},
        {{0,1,0},{0,1,0}}, {{0,-1,0},{0,-0.8,-0.6}}
    };
    zsf_face faces[]={{{0,1,2}},{{1,0,3}}};
    zsf_hinge fold={.i={0,1,2,3}};
    zsf_shell shell={panel,4,faces,2,&fold,1,0.001,2e11,0.3,0.15};
    zsf_vec force[4];
    zsf_result r;
    if (!zshellfem_eval(&shell,true,force,4,&r)) return 1;
    printf("Dent %.6f rad, stored %.6f J, dissipated %.6f J\n",
           fold.rest_angle,r.elastic,r.dissipated);
    return 0;
}
