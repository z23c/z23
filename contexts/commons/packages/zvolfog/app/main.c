/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zvolfog/zvolfog.h"
#include <stdio.h>

int main(void)
{
    zv_grid grid = {4,4,16,0.1,50,1,0.75};
    zv_medium cells[256];
    zv_result field[256], sample;
    zv_light sun = {.kind=ZV_DIRECTIONAL, .direction={0,-1,-1}, .intensity=8};
    zv_scene scene = {.base={0.08,0.01,0}, .falloff=0.1, .g=0.4,
                      .lights=&sun, .light_count=1};
    if (!zv_inject(grid,scene,cells,256) || !zv_integrate(grid,cells,256,field,256) ||
        !zv_sample(grid,field,256,(zv_vec){1.5,1.5,20},&sample)) return 1;
    printf("radiance %.9f  transmission %.9f\n", sample.radiance, sample.transmission);
    return 0;
}
