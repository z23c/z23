/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zshadowvol/zshadowvol.h"
#include <inttypes.h>
#include <stdio.h>

int main(void)
{
    const zv_vec points[] = {{1,0,0},{0,1,0},{-1,0,0},{0,-1,0},{0,0,1},{0,0,-1}};
    const zv_tri shell[] = {{{0,1,4}},{{1,2,4}},{{2,3,4}},{{3,0,4}},
                            {{1,0,5}},{{2,1,5}},{{3,2,5}},{{0,3,5}}};
    zv_vec vertices[12];
    zv_tri faces[40];
    zv_edge edges[12];
    zv_face adj[8];
    zv_volume v = {.vertices=vertices,.vertex_capacity=12,.faces=faces,.face_capacity=40,
                   .edges=edges,.edge_capacity=12,.adj=adj,.adj_capacity=8};
    zv_counts count;
    zv_light sun = {ZV_SUN,{0,0,1},20};
    if (!zv_build((zv_mesh){points,6,shell,8},sun,&v)) return 1;
    if (!zv_query(&v,(zv_vec){0,0,-2},(zv_vec){0,0,-4},&count)) return 1;
    printf("%zu edges, %zu triangles, winding %" PRId64 ", digest %016" PRIx64 "\n",
           v.ne,v.nf,count.fail,v.volume_digest);
    return 0;
}
