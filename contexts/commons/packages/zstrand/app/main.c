// SPDX-License-Identifier: Apache-2.0
#include "zstrand/zstrand.h"
#include <inttypes.h>
#include <stdio.h>

int main(void)
{
    zstr_particle p[9] = {0};
    zstr_frame f[8] = {0};
    for (int i=0; i<9; ++i) {
        p[i].pos.z = i*0.1;
        p[i].inv_mass = 1;
        if (i<8)
            f[i] = (zstr_frame){.q.w=1, .length=0.1, .inv_inertia=100};
    }
    zstr_rod r = {.count=9, .particles=p, .frames=f, .alpha_bend=0.01};
    zstr_scene s = {.dt=1.0/60, .substeps=4, .iterations=32, .attach=true,
        .orientation.w=1, .gravity.y=-9.81, .wind.x=1, .normal_drag=2};
    for (int i=0; i<60; ++i)
        if (!zstr_step(&r,&s)) {
            fputs("strand step failed\n",stderr);
            return 1;
        }
    printf("tip %.6f %.6f %.6f digest %016" PRIx64 "\n",
           p[8].pos.x,p[8].pos.y,p[8].pos.z,zstr_digest(&r));
    return 0;
}
