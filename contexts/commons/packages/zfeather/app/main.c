/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zfeather/zfeather.h"
#include <stdio.h>

int main(void)
{
    const zf_body rod = {
        .parent = -1, .joint = ZF_REVOLUTE, .axis = {{0,0,1}},
        .rotation = {{{1,0,0},{0,1,0},{0,0,1}}},
        .mass = 1, .center = {{0,-0.5,0}},
        .inertia = {{{0.084,0,0},{0,0.002,0},{0,0,0.084}}}
    };
    zf_work work;
    zf_model m = {1,&rod,{{0,-9.81,0}},&work,1};
    double angle = 0.5, speed = 0, torque = 0, acceleration;
    if (!zf_aba(&m,&angle,&speed,&torque,&acceleration,1)) return 1;
    printf("Pendulum at %.2f rad accelerates at %.9f rad/s^2\n",angle,acceleration);
    return 0;
}
