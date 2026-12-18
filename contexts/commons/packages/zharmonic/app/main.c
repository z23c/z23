/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zharmonic/zharmonic.h"
#include <stdio.h>

int main(void)
{
    zh_vec rest[] = {{0,0,0},{1,0,0},{0,1,0},{0,0,1}};
    zh_face faces[] = {{{0,2,1}},{{0,1,3}},{{0,3,2}},{{1,2,3}}};
    zh_cage cage = {rest,4,faces,4};
    zh_vec pose[] = {{0,0,0},{1,0,0},{0,1,0},{.5,0,1}};
    zh_vec p = {.25,.25,.25}, normals[4], a, b;
    double m[4], g[8];
    if (!zh_mvc(cage,p,m,4) || !zh_green(cage,p,g,8) ||
        !zh_normals(cage,pose,4,normals,4) ||
        !zh_deform(pose,4,NULL,0,m,4,1,&a,1) ||
        !zh_deform(pose,4,normals,4,g,8,1,&b,1)) return 1;
    printf("Mean value (%g, %g, %g)\nGreen (%g, %g, %g)\n",
           a.x,a.y,a.z,b.x,b.y,b.z);
    return 0;
}
