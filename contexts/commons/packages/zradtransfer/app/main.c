/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zradtransfer/zradtransfer.h"
#include <stdio.h>

int main(void)
{
    const zr_patch patches[]={
        {4,{{0,0,0},{1,0,0},{1,1,0},{0,1,0}},{0,0,0},{.8,.8,.8}},
        {4,{{0,0,1},{0,1,1},{1,1,1},{1,0,1}},{3,2,1},{.6,.3,.1}}
    };
    double f[4];
    zr_state v[2];
    zr_scene s={patches,2,f,4,v,2};
    zr_report r;
    if (zr_build(s,NULL,NULL)!=ZR_OK ||
        zr_solve(s,ZR_SHOOT,100,1e-12,&r)!=ZR_OK) return 1;
    printf("Floor RGB %.8f %.8f %.8f, %zu shots, residual %.3g\n",
           v[0].b[0],v[0].b[1],v[0].b[2],r.steps,r.residual);
    return 0;
}
