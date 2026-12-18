/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zsuspension/zsuspension.h"
#include <stdio.h>

int main(void)
{
    zs_car c = zs_default();
    zs_state s = {0};
    zs_input turn = {.ay = 4, .steer = .2};
    zs_result r;
    for (int i = 0; i < 6000; ++i)
        if (!zs_step(&c, &s, &turn, .001)) return 1;
    if (!zs_measure(&c, &s, &turn, &r)) return 1;
    printf("Steer (rad) L %.6f R %.6f\n", r.steer[0], r.steer[1]);
    printf("Loads (N) FL %.2f FR %.2f RL %.2f RR %.2f\n",
           r.normal[0], r.normal[1], r.normal[2], r.normal[3]);
    return 0;
}
