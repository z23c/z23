/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zgranule/zgranule.h"
#include <stdio.h>

int main(void)
{
    static zg_world state[2] = {{
        .material = {2e6,6e5,0.55,0.6,0.4,0.08},
        .gravity = {0,0,-9.81}, .count = 3, .planes = 2,
        .plane = {{{0,0,1},0}, {{1,0,0},0}}
    }};
    for (unsigned i = 0; i < 3; ++i)
        state[0].grain[i] = (zg_grain){
            .position = {0.06+0.02*i,0,0.1+0.12*i}, .mass = 1, .radius = 0.05
        };
    for (unsigned i = 0; i < 20000; ++i)
        if (!zg_step(&state[i%2],&state[1-i%2],0.00005)) return 1;
    for (unsigned i = 0; i < 3; ++i) {
        zg_vec p = state[0].grain[i].position;
        printf("grain %u  %.6f %.6f %.6f\n",i,p.x,p.y,p.z);
    }
    return 0;
}
