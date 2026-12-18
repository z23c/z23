/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zdrivetrain/zdrivetrain.h"
#include <inttypes.h>
#include <stdio.h>

int main(void)
{
    struct zd_config c = zd_default();
    c.mode = ZD_LSD;
    struct zd_state s = {.rpm = 2500, .left = 20, .right = 10};
    struct zd_input u = {.gear = 1, .dt = .005, .throttle = .7,
        .engagement = .5, .grip_l = 100, .grip_r = 900};
    struct zd_result r;
    if (!zd_step(&c, &u, &s, &r)) return 1;
    printf("%.1f rpm, wheel torques %.2f %.2f Nm, digest %016" PRIx64 "\n",
           s.rpm, r.drive.left, r.drive.right, zd_digest(&s));
    return 0;
}
