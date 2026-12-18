/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zmanifold/zmanifold.h"
#include <stdio.h>

int main(void)
{
    zm_face face={4,{{-1,-1,0},{1,-1,0},{1,1,0},{-1,1,0}}};
    zm_pose a=zm_identity(), b=a;
    b.origin=(zm_vec){0.5,0.5,-0.01};
    zm_contact points[ZM_LIMIT];
    zm_patch patch;
    zm_stats stats;
    int n=zm_clip(&face,a,&face,b,points,ZM_LIMIT);
    if (n<0 || !zm_reduce(&patch,points,(size_t)n) || !zm_measure(&patch,&stats))
        return 1;
    printf("%zu contacts, area %.6f, span %.6f\n",patch.count,stats.area,stats.span);
    return 0;
}
