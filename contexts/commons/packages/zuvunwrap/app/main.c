/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zuvunwrap/zuvunwrap.h"
#include <stdio.h>

int main(void)
{
    const zuv_point points[] = {{0,0,0},{1,0,0},{0,1,0},{0,1,1}};
    const zuv_triangle triangles[] = {{{0,1,2}},{{2,1,3}}};
    zuv_uv uv[4];
    zuv_vertex_work vertices[4];
    zuv_face_work faces[2];
    zuv_metric metrics[2];
    zuv_result result;
    if (zuv_unwrap(points,4,triangles,2,SIZE_MAX,SIZE_MAX,uv,vertices,4,
                   metrics,faces,2,&result) != ZUV_OK) {
        fputs("Could not parameterize the folded patch.\n",stderr);
        return 1;
    }
    printf("Pins %zu and %zu, %zu flips\n",result.a,result.b,result.flips);
    for (size_t i = 0; i < 4; ++i)
        printf("%zu  %.8f %.8f\n",i,uv[i].u,uv[i].v);
    for (size_t i = 0; i < 2; ++i)
        printf("Area %.6f  ratio %.6f  stretch %.6f\n",
               metrics[i].signed_area,metrics[i].ratio,metrics[i].stretch);
    return 0;
}
