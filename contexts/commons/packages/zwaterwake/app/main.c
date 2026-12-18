/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zwaterwake/zwaterwake.h"
#include <stdio.h>

int main(void)
{
    static zw_cell water[96*64];
    zw_grid g = {water, 96*64, 96, 64, 12, 1, 0.08, 9.81};
    for (size_t i = 0; i < g.capacity; ++i) water[i].depth = 3;
    zw_hull ship = {20, 32, 0, 5};
    if (!zw_stamp(g, ship, 0.1)) return 1;
    for (int i = 0; i < 120; ++i) {
        if (!zw_stamp(g, ship, -0.1)) return 1;
        ship.x += ship.speed * g.dt;
        if (!zw_stamp(g, ship, 0.1) || !zw_step(g)) return 1;
        zw_sample s;
        double wake;
        if (!zw_measure(g, ship, 0.1, 1000, &s) ||
            !zw_kelvin(ship, g.gravity, 0.02, 30, 35, &wake)) return 1;
        if (i % 10 == 0)
            printf("x %.2f  pitch %.5f  roll %.5f  drag %.3f  wake %.5f\n",
                   ship.x, s.pitch, s.roll, s.drag, wake);
    }
    return 0;
}
