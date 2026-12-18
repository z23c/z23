/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zaerofoil/zaerofoil.h"
#include <stdio.h>

int main(void)
{
    za_solution p;
    if (!za_trim(55, 1000, &p)) return 1;
    printf("55 m/s at 1000 m, alpha %.5f deg, elevator %.5f deg, throttle %.5f\n",
           p.alpha * 180 / ZA_PI, p.control.elevator * 180 / ZA_PI, p.control.throttle);
    for (int i = 0; i < 500; ++i)
        if (!za_step(&p.state, &p.control, 0.01, &p.state)) return 1;
    printf("After 5 s, north %.6f m, altitude %.9f m\n",
           p.state.position.x, -p.state.position.z);
    return 0;
}
