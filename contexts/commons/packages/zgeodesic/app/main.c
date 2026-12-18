/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zgeodesic/zgeodesic.h"
#include <stdio.h>

int main(void)
{
    const zg_point p[] = {{0,0,0},{1,0,0},{1,1,0},{0,1,0}};
    const zg_triangle t[] = {{{0,1,2}},{{0,2,3}}};
    zg_vertex v[4];
    zg_face f[2];
    zg_mesh mesh;
    size_t source = 0, path[4];
    if (!zg_build(&mesh,p,4,t,2,v,4,f,2,ZG_VORONOI) ||
        !zg_distance(&mesh,&source,1)) return 1;
    size_t count = zg_path(&mesh,2,path,4);
    for (size_t i = 0; i < count; ++i)
        printf("vertex %zu  distance %.8f\n",path[i],v[path[i]].distance);
    return count == 0;
}
