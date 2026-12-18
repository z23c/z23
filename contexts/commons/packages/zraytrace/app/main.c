/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zraytrace/zraytrace.h"

#include <stdio.h>

int main(void)
{
    static zrt_bvh tree;
    static float rgb[32*32*3];
    const zrt_triangle scene[] = {
        {{-5,0,-5},{0,0,5},{5,0,-5},{.6,.6,.6},.9},
        {{-1,2,-1},{1,2,-1},{0,2,1},{1,.2,.1},0}
    };
    const zrt_camera camera = {{0,1,3},{0,-.4,-1},{0,1,0},{1,2,0},60,4,16,42};
    if (!zrt_bvh_build(&tree, scene, 2) ||
        !zrt_render_tile(&tree, &camera, 32, 32, rgb, 32*32*3)) {
        fputs("CPU reference render failed\n", stderr);
        return 1;
    }
    size_t i = 3*(16*32+16);
    printf("ZRT_BACKEND_CPU_REF 32x32 center linear RGB %.6f %.6f %.6f\n",
           (double)rgb[i], (double)rgb[i+1], (double)rgb[i+2]);
    static zrt_path_scene world;
    const zrt_material materials[2] = {
        {.kind=ZRT_DIFFUSE}, {.emission={6,3,1}}
    };
    const zrt_ray ray = {{0,1,0},{0,-1,0},0,10};
    zrt_probe probes[8];
    zrt_rcache cache;
    zrt_vec bounce, nearby;
    if (!zrt_path_init(&world,&tree,materials,2,(zrt_vec){0}) ||
        !zrt_path_trace(&world,&ray,64,42,bounce) ||
        !zrt_rcache_init(&cache,probes,8,1,.25) ||
        !zrt_rcache_insert(&cache,(zrt_vec){0},bounce) ||
        !zrt_rcache_query(&cache,(zrt_vec){.25,0,0},nearby)) {
        fputs("Path or probe evaluation failed\n",stderr);
        return 1;
    }
    printf("64 spp nearby bounce %.6f %.6f %.6f\n",nearby[0],nearby[1],nearby[2]);
    return 0;
}
