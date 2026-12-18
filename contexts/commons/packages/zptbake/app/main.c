/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zptbake/zptbake.h"
#include <stdio.h>

int main(void)
{
    const zpt_triangle scene[]={
        {.p={{0,0,0},{1,0,0},{0,1,0}},.uv2={{0,0},{1,0},{0,1}},.rho=0.8},
        {.p={{0,0,1},{0,1,1},{1,0,1}},.emission=5}
    };
    zpt_texel atlas[16];
    zpt_job job={4,4,0,0,4,4,0,256,42,true};
    if (!zptbake(scene,2,job,atlas,16) || !zptbake_dilate(atlas,16,4,4,1))
        return 1;
    for (int i=0; i<16; ++i) {
        double value=atlas[i].samples ? atlas[i].sum/atlas[i].samples : 0;
        printf("%7.4f%c",value,i%4==3 ? '\n' : ' ');
    }
    return 0;
}
