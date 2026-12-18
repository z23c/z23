/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zflip/zflip.h"
#include <stdio.h>

int main(void)
{
    zflip_config c = {.nx=12,.ny=10,.nz=1,.gravity={0,-9.81},.iterations=200,
                      .kernel=ZFLIP_QUADRATIC,.alpha=.95};
    double arena[13*13*11*2];
    zflip_particle p[32];
    for (int i=0; i<32; ++i)
        p[i] = (zflip_particle){.x={i%4+.5,i/4+.5},.mass=1};
    for (int k=1; k<=50; ++k) {
        zflip_result r = zflip_step(c,p,32,.025,arena,sizeof arena/sizeof *arena);
        if (!r.ok) return 1;
        if (k%10 == 0)
            printf("t %.2f  top tracer (%.4f, %.4f)  max divergence %.3g\n",
                   k*.025,p[31].x[0],p[31].x[1],r.max_div);
    }
    return 0;
}
