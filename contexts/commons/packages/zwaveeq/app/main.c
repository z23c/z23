/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zwaveeq/zwaveeq.h"
#include <stdio.h>

int main(void)
{
    enum { N = 25, capacity = 3*N*N*N };
    static double storage[capacity];
    zwaveeq room;
    zwaveeq_config grid = {.nx=N,.ny=N,.nz=N,.c=343,.dt=0.0001,.h=0.07,
                            .mur=true,.sponge=4};
    if (!zwaveeq_init(&room,grid,storage,capacity)) return 1;
    puts("seconds,pressure");
    for (int n = 1; n <= 120; ++n) {
        double t = n*grid.dt;
        zwaveeq_source src = {9,12,12,zwaveeq_ricker(t,0.002,500)};
        if (!zwaveeq_step(&room,&src)) return 1;
        printf("%.6f,%.12g\n",t,zwaveeq_probe(&room,15.5,12.25,12));
    }
    return 0;
}
