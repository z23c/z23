/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zclothsim/zclothsim.h"
#include <stdio.h>

int main(void)
{
    zc_cloth s = {
        .points=3, .links=2, .gravity={0,-9.81,0}, .damping=12,
        .compliance={[ZC_WARP]=0.001},
        .point={{.p={0,2,0}}, {.p={0,1,0},.inv_mass=1}, {.inv_mass=1}},
        .link={{0,1,ZC_WARP,1,0},{1,2,ZC_WARP,1,0}}
    };
    for (unsigned i=0; i<240; ++i)
        if (!zc_step(&s,1.0/60,2,6)) return 1;
    printf("Hanging strip extension %.8f m\n",-s.point[2].p.y);
    return 0;
}
