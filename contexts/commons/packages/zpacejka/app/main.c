/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zpacejka/zpacejka.h"
#include <math.h>
#include <stdio.h>

int main(void)
{
    zp_car car = zp_default();
    zp_input input = {.steer = 0.08, .engine_torque = 30, .gear = 2, .bias = 0.15};
    zp_state state = {0};
    state.v[ZP_VX] = 8;
    for (int i = 0; i < 4; ++i)
        state.v[ZP_SPIN + i] = 8 / car.radius;
    for (int i = 0; i < 3000; ++i)
        if (!zp_step(&car, &input, &state, 0.001, &state))
            return 1;
    printf("After 3 s, position (%.3f, %.3f) m, speed %.3f m/s, yaw %.3f rad\n",
           state.v[ZP_X], state.v[ZP_Y], hypot(state.v[ZP_VX], state.v[ZP_VY]),
           state.v[ZP_YAW]);
    return 0;
}
