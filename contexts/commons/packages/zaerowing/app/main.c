/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zaerowing/zaerowing.h"
#include <inttypes.h>
#include <stdio.h>

int main(void)
{
    zaerowing_strip wing[16];
    for (int i = 0; i < 16; ++i) {
        wing[i] = (zaerowing_strip){
            .arm.y = (i - 7.5) * 0.75, .area = 1.125, .chord = 1.5, .span = 12,
            .foil = {8, 0.85, 0.012, -0.02, 0.26, 0.15},
            .aileron_gain = i < 4 ? 0.5 : i >= 12 ? -0.5 : 0
        };
    }
    zaerowing_state s = {.velocity = {50, 0, 4}, .height = 2, .aileron = 0.04};
    zaerowing_loads a;
    if (!zaerowing_integrate(&s, wing, 16, 16, &a)) return 1;
    printf("Force (N) %.3f %.3f %.3f\nMoment (N m) %.3f %.3f %.3f\n%016" PRIx64 "\n",
           a.force.x, a.force.y, a.force.z, a.moment.x, a.moment.y, a.moment.z, a.digest);
    return 0;
}
