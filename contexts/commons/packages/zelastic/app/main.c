/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zelastic/zelastic.h"
#include <stdio.h>

int main(void)
{
    ze_material m = {.model=ZE_SAND, .young=1200, .poisson=0.25,
                     .friction=0.52, .yield=80, .hardening=100};
    ze_state initial = {ZE_IDENTITY,0};
    ze_mat trial = {{{0.9,0,0},{0.8,0.9,0},{0,0,0.9}}};
    for (int i=0; i<2; ++i) {
        ze_result r;
        if (!ze_step(&m,&trial,&initial,&r,1)) return 1;
        printf("%s shear stress %.9g  plastic strain %.9g  residual %.3g\n",
               i ? "metal" : "sand",r.tau.c[1].x,r.state.accumulated,r.residual);
        m.model = ZE_J2;
    }
    return 0;
}
