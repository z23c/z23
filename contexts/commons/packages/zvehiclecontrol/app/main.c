/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zvehiclecontrol/zvehiclecontrol.h"
#include <stdio.h>

int main(void)
{
    struct zvc_config config = zvc_default();
    struct zvc_state state = {0};
    struct zvc_input input = {.steer = .65, .throttle = .8, .gear_req = 3};
    struct zchassis_state feedback = {.vx = 15, .slip = {0, 0, .3, .25}};
    struct zvc_output out;
    if (!zvc_step(&config, &input, &feedback, .25, &state, &out))
        return 1;
    feedback.yaw_rate = out.r_target + .4;
    if (!zvc_step(&config, &input, &feedback, .02, &state, &out))
        return 1;

    printf("Front wheel angles %.4f %.4f rad\n", out.delta_fl, out.delta_fr);
    printf("Throttle %.3f, requested gear %d\n", out.throttle_out, out.gear_req);
    printf("Brake torque %.1f %.1f %.1f %.1f N m\n",
           out.brake_torque[ZVC_FL], out.brake_torque[ZVC_FR],
           out.brake_torque[ZVC_RL], out.brake_torque[ZVC_RR]);
    printf("ABS %d, TCS %d, ESC %d\n", out.abs_active, out.tcs_active, out.esc_active);
    return !(out.tcs_active && out.esc_active && out.brake_torque[ZVC_FR] > 0);
}
