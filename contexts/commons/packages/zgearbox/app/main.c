/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zgearbox/zgearbox.h"
#include <stdio.h>

int main(void)
{
    const zg_box box = {3, -3, {3, 2, 1}, 4, 0.95, 1500, 4500};
    zg_shaft shaft;
    zg_split wheels;
    if (!zg_transmit(&box, 2, 120, 30, &shaft)) return 1;
    zg_axle axle = {ZG_VISCOUS, shaft.torque, 28, 32, 3, 20};
    if (!zg_distribute(&axle, &wheels)) return 1;
    printf("Input %.1f rad/s, wheel torques %.1f and %.1f Nm\n",
           shaft.speed, wheels.left, wheels.right);
    return 0;
}
