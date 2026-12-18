/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zdecalproj/zdecalproj.h"
#include <stdio.h>

int main(void)
{
    const zdp_box box = {
        .right={1,0,0}, .up={0,1,0}, .forward={0,0,1},
        .half_extent={1,1,0.25}, .normal_offset=0.0001, .depth_fade=0.2
    };
    const zdp_triangle wall = {.position={{-4,-3,0},{4,-3,0},{0,5,0}}};
    zdp_vertex v[21];
    size_t count;
    if (!zdecalproj_project(&box,&wall,1,v,21,&count)) return 1;
    for (size_t i = 0; i < count; ++i)
        printf("(%g %g %g) uv (%g %g) alpha %g\n",v[i].position.x,v[i].position.y,
               v[i].position.z,v[i].u,v[i].v,v[i].alpha);
    return 0;
}
