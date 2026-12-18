/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zrigskin/zrigskin.h"
#include <stdio.h>

int main(void)
{
    zr_vertex wrist = {{1,0,0},{1,0,0},{0,0,1}}, dual, linear;
    zr_bone bones[] = {{.rotation.w=1}, {.rotation.v.z=1}};
    zr_skin skin = {{0,1},{0.5,0.5}};
    zr_delta crease = {.position.z=0.125};
    double w = zr_pose(bones[1].rotation,bones[1].rotation,0.5,ZR_GAUSSIAN);
    zr_shape shape = {0,1,w};
    zr_mesh mesh = {&wrist,&skin,1,bones,2,&shape,1,&crease,1};
    if (!zr_deform(&mesh,ZR_DQS,&dual,1) || !zr_deform(&mesh,ZR_LBS,&linear,1))
        return 1;
    printf("Midpoint DQS (%.3f, %.3f), LBS (%.3f, %.3f), crease %.3f\n",
           dual.position.x,dual.position.y,linear.position.x,linear.position.y,
           dual.position.z);
    return 0;
}
