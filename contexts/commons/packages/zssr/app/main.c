/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zssr/zssr.h"
#include <stdio.h>

int main(void)
{
    double depth[64], pyramid[127];
    for (size_t x = 0; x < 64; ++x) depth[x] = x == 48 ? 0.57 : 1;
    zssr_map map = {pyramid,127,64,1,false};
    if (!zssr_build(map,depth,64)) return 1;
    zssr_sample s = zssr_ggx((zssr_vec){-1,0,1},0,0.5,0.5);
    zssr_ray ray = {{1.5,0.5,0.1},{61.5,0.5,0.1+0.6*s.direction.z/s.direction.x},
                    0.002,0,0.5,128,false};
    zssr_result hit = zssr_trace(map,ray);
    if (!hit.hit) return 1;
    printf("wall x=%.2f confidence=%.2f steps=%zu\n",
           hit.point.x,hit.confidence,hit.steps);
    return 0;
}
