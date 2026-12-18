/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zdelaunay/zdelaunay.h"
#include <stdio.h>

int main(void)
{
    zd_point sites[] = {{0,0},{4,0},{4,4},{0,4},{2,2}};
    zd_mesh mesh;
    zd_hit hit;
    zd_polygon cell;
    if (!zd_build(&mesh,sites,5) ||
        !zd_locate(&mesh,(zd_point){2,1},0,&hit) ||
        !zd_clip_cell(&mesh,4,sites[0],sites[2],&cell)) return 1;
    printf("%d triangles, %d hull sites, query in triangle %d\n",
           mesh.faces,mesh.boundary,hit.face);
    for (int i = 0; i < cell.count; ++i)
        printf("cell vertex (%g, %g)\n",cell.vertex[i].x,cell.vertex[i].y);
    return 0;
}
