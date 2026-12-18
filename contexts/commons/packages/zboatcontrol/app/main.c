/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zboatcontrol/zboatcontrol.h"

#include <stdio.h>

int main(void)
{
    const zbc_config boat = {
        .prop_type = ZBC_SINGLE_SCREW, .density = 1025, .diameter = 0.6,
        .max_prop_rps = 14, .max_rudder_deg = 35, .rudder_rate_rad_s = 0.6,
        .rudder_area = 0.45, .rudder_aft = 2, .rudder_depth = 0.5,
        .prop_aft = 2, .prop_depth = 0.3
    };
    const zbc_input helm = {
        .dt = 0.2, .body_to_world = {1, 0, 0, 0},
        .helm = 0.4, .throttle = 0.3, .submersion = 1
    };
    zbc_state state = {0};
    zbc_output out;
    if (zbc_step(&boat, &helm, &state, &out) != ZCONTRACT_OK)
        return 1;
    printf("Surge %.2f N, starboard yaw %.2f N m, roll about aft %.2f N m\n",
           -out.body.force.z, -out.body.torque.y, out.body.torque.z);
    return 0;
}
