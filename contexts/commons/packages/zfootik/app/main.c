/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zfootik/zfootik.h"
#include <stdio.h>

int main(void)
{
    zfootik_limb legs[] = {
        {{-.2,2,0},{-.2,0,0},{-.2,1,1},1,1,0},
        {{ .2,2,0},{ .2,-.2,0},{.2,1,1},1,1,0}
    };
    zfootik_pose poses[2];
    zfootik_foot foot = {0};
    double drop;
    if (zfootik_contact(&foot,true,legs[1].target,(zfootik_vec){0,1,.4},.6,.4)
        || zfootik_drop(legs[0],legs[1],.5,&drop))
        return 1;
    legs[1].target = foot.point;
    for (size_t i = 0; i < 2; ++i)
        legs[i].root.y -= drop;
    if (zfootik_solve(legs,2,poses,2))
        return 1;
    printf("drop %.3f, knees %.3f %.3f, planted tilt (w,x) %.3f %.3f\n",
           drop,poses[0].joint.y,poses[1].joint.y,foot.tilt.w,foot.tilt.x);
    return 0;
}
