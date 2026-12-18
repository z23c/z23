/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zgrasp/zgrasp.h"
#include <stdio.h>

int main(void)
{
    const zg_request crate = {
        .object_pose = {.pos = {0, 1, 0}, .quat_xyzw = {.w = 1}},
        .shape = {.kind = ZG_BOX, .box_half_extents_m = {0.225, 0.18, 0.20}},
        .hand_side = ZG_RIGHT, .approach_dir = {-1, 0, 0}, .mass_kg = 18,
        .hand_span_m = 0.20, .palm_thickness_m = 0.02,
        .max_single_hand_kg = 8, .max_two_hand_kg = 24, .max_carry_span_m = 0.75
    };
    zg_grasp grasp;
    if (zg_solve_grasp(&crate, &grasp) != ZG_OK || grasp.kind != ZG_TWO_HAND_CARRY)
        return 1;
    for (unsigned i = 0; i < grasp.hand_count; ++i) {
        zg_vec3 p = grasp.hands[i].wrist.pos;
        printf("%s wrist (%.3f, %.3f, %.3f) m\n", i == 0 ? "left" : "right", p.x, p.y, p.z);
    }

    zg_hold_request lifting = {
        .mass_kg = crate.mass_kg, .mu = 0.7, .hand_count = grasp.hand_count,
        .grip_normal_force_n = {450, 450}, .a_world = {0, 2 * 9.80665, 0}
    };
    zg_hold hold;
    if (zg_check_hold(&lifting, &hold) != ZG_OK || !hold.stable) return 1;
    printf("Dry grip margin %.2f N\n", hold.safety_margin);
    lifting.mu = 0.05;
    if (zg_check_hold(&lifting, &hold) != ZG_OK || !hold.slipping) return 1;
    printf("Oily grip margin %.2f N\n", hold.safety_margin);
    return 0;
}
