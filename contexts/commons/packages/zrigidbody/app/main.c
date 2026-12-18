/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zrigidbody/zrigidbody.h"
#include <stdio.h>

int main(void)
{
    zr_state body = {.orientation.w=1, .omega={0.01,5,0}};
    zr_vec moments = {1,2,2.5};
    puts("time omega_y world_Ly energy");
    for (int k=0; k<=2000; ++k) {
        if (k%100==0) {
            zr_diagnostics d;
            if (!zr_measure(body.orientation,moments,body.omega,&d)) return 1;
            printf("%.2f %.8f %.8f %.8f\n",k*0.01,body.omega.y,d.momentum.y,d.energy);
        }
        if (k<2000 && !zr_coast(&body,moments,0.01)) return 1;
    }
    return 0;
}
