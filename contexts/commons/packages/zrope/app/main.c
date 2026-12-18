/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zrope/zrope.h"
#include <stdio.h>

int main(void)
{
    zr_vec points[9];
    zr_curve curve;
    double hold, advantage;
    if (!zr_catenary((zr_vec){0,0}, (zr_vec){8,0}, 10, 9, points, 9, &curve)
        || !zr_capstan(100, 0.25, 3.141592653589793, &hold)
        || !zr_pulley(4, 0.95, &advantage)) return 1;
    printf("Sag %.4f m, wrap limit %.2f N, tackle gain %.4f\n",
           -points[4].y, hold, advantage);
    zr_node rope[2] = {{.fixed=true,.rest=1}, {.position={0,-1},.payload=2}};
    zr_material cable = {1e9,0.0001,0.2,0,500,true};
    zr_drum drum = {1,0};
    if (!zr_winch(&drum,-0.1,1,0.01,0.001)) return 1;
    rope[0].rest = drum.length;
    if (!zr_step(rope,2,2,cable,(zr_vec){0,-9.81},0.01,8)) return 1;
    printf("Reeling at %.3f m/s, tension %.3f N\n", drum.speed, rope[0].tension);
    return 0;
}
