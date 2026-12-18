/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zbowldyn/zbowldyn.h"
#include <stdio.h>

int main(void)
{
    zb_shape shape = {.radius=.108,.inner=.08,.density=1300,
                      .axes={.074,.05,.035},.core_mass=2.7};
    zb_ball b;
    zb_lane lane;
    zb_state s = {.q.w=1,.velocity={7,-.22,0}};
    if (!zb_build(&shape,&b) || !zb_fill(&lane,ZB_HOUSE,18e-6)) return 1;
    s.momentum = (zb_vec){-36*b.inertia[0][0],38*b.inertia[1][1],7*b.inertia[2][2]};
    printf("Mass %.4f kg, RG %.6f / %.6f / %.6f m\n",b.mass,b.rg[0],b.rg[1],b.rg[2]);
    double low = 0, x = 0;
    for (int i = 0; i < 8000 && s.position.x < 18.28; ++i) {
        if (!zb_step(&b,&s,&lane,1000,.0005)) {
            fprintf(stderr,"Step %d failed at x=%.4f m\n",i+1,s.position.x);
            return 1;
        }
        if (s.position.y < low) {
            low = s.position.y;
            x = s.position.x;
        }
    }
    if (s.position.x < 18.28) {
        fprintf(stderr,"Ball reached only x=%.4f m after 8000 steps\n",s.position.x);
        return 1;
    }
    printf("Breakpoint (%.4f, %.4f) m, finish %.4f m, PAP travel %.4f m\n",
           x,low,s.position.y,s.flare);
    return 0;
}
