/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zvoronoi/zvoronoi.h"
#include <stdio.h>

int main(void)
{
    zv_input in = {.count=3, .corners=4, .domain={{0,0},{1,0},{1,1},{0,1}},
        .sites={{{0,0},0,1},{{1,0},0,3},{{0,1},0,5}}};
    zv_diagram d;
    double f;
    if (!zv_sibson(&in,(zv_point){0.25,0.25},&f) || !zv_lloyd(&in,&d)) return 1;
    printf("sample %.6f, initial energy %.6f\n", f, d.energy);
    if (!zv_build(&in,&d)) return 1;
    printf("relaxed energy %.6f\n", d.energy);
    in.sites[0].weight = 0.125;
    if (!zv_build(&in,&d)) return 1;
    for (size_t i = 0; i < in.count; ++i)
        printf("power cell %zu area %.6f\n", i, d.cells[i].area);
    return 0;
}
