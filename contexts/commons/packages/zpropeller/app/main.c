/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zpropeller/zpropeller.h"
#include <stdio.h>

int main(void)
{
    zp_rotor rotor = {0.2, 1, 0.12, 1.6, 0.45, 3, 101};
    zp_flight flight = {.density = 1.225, .rpm = 1800};
    zp_station stations[101];
    zp_result result;
    puts("m/s     thrust N   torque Nm   efficiency");
    for (int speed = 0; speed <= 46; speed += 2) {
        flight.speed = speed;
        if (!zp_solve(&rotor, &flight, stations, 101, &result)) return 1;
        printf("%3d %12.3f %11.3f %12.5f\n", speed, result.thrust,
               result.torque, result.efficiency);
    }
    return 0;
}
