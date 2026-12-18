/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zmuscle/zmuscle.h"
#include <stdio.h>

int main(void)
{
    zmuscle_fiber pair[2] = {{
        .optimal_length = 0.1, .max_force = 600, .max_speed = 1,
        .eccentric_limit = 1.6, .resting_angle = 0.2,
        .radius_a = 0.025, .radius_b = 0.018, .moment_arm = 0.03,
        .tau_act = 0.015, .tau_deact = 0.05, .excitation = 0.8
    }};
    pair[1] = pair[0];
    pair[1].moment_arm = -0.03;
    pair[1].excitation = 0.2;
    zmuscle_joint joint = {.inertia = 0.2};
    zmuscle_result out[2];
    for (int step = 0; step < 100; ++step) {
        for (size_t i = 0; i < 2; ++i) {
            pair[i].length = pair[i].optimal_length - pair[i].moment_arm * joint.angle;
            pair[i].velocity = -pair[i].moment_arm * joint.speed;
        }
        if (!zmuscle_step(pair, 2, 0.001, out, 2, &joint)) return 1;
        for (size_t i = 0; i < 2; ++i) pair[i].activation = out[i].activation;
    }
    printf("Joint %.6f rad, flexor radius %.6f m, net torque %.6f Nm\n",
           joint.angle, out[0].radius_a, out[0].torque + out[1].torque);
    return 0;
}
