/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zvoxelao/zvoxelao.h"
#include <inttypes.h>
#include <stdio.h>

int main(void)
{
    double depth[49];
    for (int i = 0; i < 49; ++i)
        depth[i] = i%7 > 3 ? 2 : 4;
    zvoxelao_view view = {depth, 7, 7, 49, 1, 6, 4, 3};
    zvoxelao_result p;
    if (!zvoxelao_sample(&view, 3, 3, (zvoxelao_vec){0,0,1}, &p))
        return 1;
    zvoxelao_vec rgb = gtao_multibounce(p.ao, (zvoxelao_vec){0.9,0.5,0.1});
    printf("ao %.6f bent %.6f %.6f %.6f rgb %.6f %.6f %.6f digest %016" PRIx64 "\n",
           p.ao, p.bent.x, p.bent.y, p.bent.z, rgb.x, rgb.y, rgb.z, zvoxelao_digest(p));
    return 0;
}
