/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "ztessel/ztessel.h"
#include <stdio.h>

static double offset(zt_vertex v, const void *context)
{
    (void)context;
    return 0.1*v.p.x*v.p.y;
}

int main(void)
{
    zt_vec x={1,0,0}, y={0,1,0}, z={0,0,1};
    zt_triangle face = {{{x,x},{y,y},{z,z}}}, mesh[64];
    zt_patch patch;
    zt_screen a={0,0,x}, b={60,0,y}, c={0,40,z};
    zt_factors f = {zt_factor(a,b,20,0.5),zt_factor(b,c,20,0.5),zt_factor(c,a,20,0.5)};
    if (!zt_build(&face,&patch) || !zt_emit(&patch,f,offset,NULL,mesh,64)) return 1;
    zt_vec p = mesh[0].v[1].p;
    printf("%zu triangles, first edge sample (%.6f, %.6f, %.6f)\n",zt_count(f),p.x,p.y,p.z);
    return 0;
}
