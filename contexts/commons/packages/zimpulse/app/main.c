/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zimpulse/zimpulse.h"
#include <stdio.h>

int main(void)
{
    zi_body bodies[2] = {[1] = {.inv_mass=1, .velocity={2,-3,0}}};
    zi_constraint floor = {.b=1, .axis={0,1,0}, .friction=0.5, .depth=0.01, .erp=0.2};
    zi_system scene = {bodies,2,2,&floor,1,1,1.0/60,32,false,0};
    if (!zi_solve(&scene)) return 1;
    printf("normal %.3f  slide %.3f  correction %.3f  residual %.3g\n",
           floor.lambda[0], bodies[1].velocity.x, bodies[1].push.y, scene.residual);
    return 0;
}
