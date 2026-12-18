/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zkinematics/zkinematics.h"
#include <stdio.h>

int main(void)
{
    zk_body arm = {.count=2};
    for (int i = 0; i < 2; ++i)
        arm.joint[i] = (zk_joint){.parent=i-1, .dof=1, .offset={i,0,0},
            .axis={0,0,1}, .mass=1, .centroid={.5,0,0}, .angle={{.3,-3,3,0}}};
    zk_goals goals = {.count=1, .damping=.02, .max_step=.2,
                      .task={{1,{1,0,0},{1,1,0},{1,1,1}}}};
    for (int i = 0; i < 20; ++i)
        if (!zk_step(&arm,&goals)) return 1;
    zk_jacobian hand;
    if (!zk_measure(&arm,1,goals.task[0].local,&hand)) return 1;
    printf("Hand (%.8f, %.8f, %.8f)\n",hand.point.x,hand.point.y,hand.point.z);
    return 0;
}
