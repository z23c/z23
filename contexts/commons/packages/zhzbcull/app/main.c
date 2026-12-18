/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zhzbcull/zhzbcull.h"
#include <stdio.h>

int main(void)
{
    float wall[15], levels[18];
    for (unsigned i = 0; i < 15; ++i) wall[i] = 0.75f;
    zhzbcull_image pyramid = {levels, 18, 5, 3};
    if (!zhzbcull_build(pyramid, wall, 15)) return 1;
    const float m[16] = {1,0,0,0, 0,1,0,0, 0,0,1,0, 0,0,0,1};
    zhzbcull_box box = {{-0.5f,-0.5f,0.2f}, {0.5f,0.5f,0.3f}};
    puts(zhzbcull_occluded(pyramid, zhzbcull_project(m, &box)) ? "occluded" : "visible");
    return 0;
}
