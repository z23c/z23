/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zwarpgrid/zwarpgrid.h"
#include <stdio.h>

int main(void)
{
    static zw_mesh mesh;
    static zw_spline spline;
    zw_point p[] = {{{0,0}},{{1,0}},{{1,1}},{{0,1}}};
    zw_face f[] = {{{0,1,2}},{{0,2,3}}};
    zw_handle h[] = {{0,{{0,0}}},{1,{{1,0}}},{2,{{1.4,1.2}}}};
    if (!zw_init(&mesh,2,4,p,2,f,ZW_UNIFORM,3,h)) return 1;
    for (int i = 0; i < 32; ++i)
        if (!zw_step(&mesh)) return 1;
    zw_point center = {{0.5,0.5}}, result;
    if (!zw_fit(&spline,2,4,p,mesh.position,0) ||
        !zw_warp(&spline,&center,&result)) return 1;
    printf("ARAP energy %.8f, warped center (%.6f, %.6f)\n",
           mesh.energy,result.v[0],result.v[1]);
    return 0;
}
