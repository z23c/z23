/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zmetaball/zmetaball.h"
#include <inttypes.h>
#include <stdio.h>

int main(void)
{
    const zm_ball balls[] = {{{-0.48,0,0},1,1}, {{0.48,0,0},1,1}};
    const zm_cloud cloud = {balls,2,0.5};
    static zm_node nodes[25*25*25];
    static zm_vertex vertices[12000];
    static zm_triangle faces[24000];
    static zm_edge table[48000];
    zm_grid g = {{-1.5,-1.5,-1.5},0.125,24,zm_metaballs,&cloud,nodes,25*25*25};
    zm_mesh mesh = {vertices,faces,12000,24000,0,0};
    for (int dual = 0; dual <= 1; ++dual) {
        zm_stats s;
        bool ok = dual ? zm_dual(g,&mesh) : zm_march(g,&mesh);
        if (!ok || !zm_measure(&mesh,table,48000,&s)) {
            fputs("Surface extraction or closure check failed\n",stderr);
            return 1;
        }
        printf("%s vertices=%zu triangles=%zu volume=%.6f Euler=%" PRId64 "\n",
               dual ? "DC" : "MT",mesh.nv,mesh.nf,s.volume,s.euler);
    }
    return 0;
}
