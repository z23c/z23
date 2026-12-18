/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zhelmholtz/zhelmholtz.h"
#include <inttypes.h>
#include <stdio.h>

int main(void)
{
    zh_grid grid = {6,6,6};
    zh_vec field[216], flow[216], gradient[216];
    double phi[216];
    zh_wall floor_wall = {.shape=ZH_PLANE,.normal_or_halfsize={0,1,0},.width=.6};
    for (size_t i = 0; i < 216; ++i) {
        zh_vec p = {i%6*.25,i/6%6*.25,i/36*.25};
        zh_sample s;
        if (!zh_noise(p,1.2,42,&floor_wall,&s)) return 1;
        field[i] = s.velocity;
    }
    zh_stats before, after;
    if (!zh_project(grid,field,flow,gradient,phi,300,1e-10) ||
        !zh_measure(grid,field,&before) || !zh_measure(grid,flow,&after)) return 1;
    printf("max divergence %.6g -> %.6g, energy %.8g, digest %016" PRIx64 "\n",
           before.max_divergence,after.max_divergence,after.energy,after.digest);
    return 0;
}
