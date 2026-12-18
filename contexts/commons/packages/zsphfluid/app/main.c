/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zsphfluid/zsphfluid.h"
#include <stdio.h>

int main(void)
{
    zs_particle p[8] = {0};
    zs_work w[8];
    for (unsigned i = 0; i < 8; ++i)
        p[i].x = (zs_vec){1+(i&1)*0.5,2+(i>>1&1)*0.5,1+(i>>2)*0.5};
    zs_fluid f = {.p=p,.w=w,.n=8,.h=1,.mass=1,.rho0=6,
                  .box={4,4,4},.gravity={0,-9.81,0},.xsph=0.05,
                  .viscosity=0.2,.cohesion=0.01};
    for (int frame = 1; frame <= 100; ++frame) {
        if (!zs_step(f,0.01)) return 1;
        if (frame%10 == 0)
            printf("t %.2f  height %.6f  density %.6f\n",
                   frame*0.01,p[0].x.y,w[0].density);
    }
    return 0;
}
