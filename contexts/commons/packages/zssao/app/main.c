/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zssao/zssao.h"
#include <stdio.h>

int main(void)
{
    double depth[9] = {1,2,2, 1,2,2, 1,2,2};
    zssao_vec normal[9], bent[9];
    double light[9], tmp[9], filtered[9];
    for (unsigned i = 0; i < 9; ++i) normal[i] = (zssao_vec){0,0,1};
    zssao_view view = {3,3,9,depth,normal};
    if (!zssao_compute(view, 0.1, 1, 32, light, bent, 9) ||
        !zssao_filter(view, light, tmp, filtered, 9, 1, 1, 0.1, 0.2)) return 1;
    double v = filtered[4];
    printf("visibility %.6f  bent (%.4f %.4f %.4f)  bounce (%.4f %.4f %.4f)\n",
           v, bent[4].x, bent[4].y, bent[4].z,
           zssao_bounce(v,0.8), zssao_bounce(v,0.4), zssao_bounce(v,0.2));
    return 0;
}
