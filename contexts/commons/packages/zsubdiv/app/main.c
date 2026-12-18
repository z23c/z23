/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zsubdiv/zsubdiv.h"
#include <stdio.h>

int main(void)
{
    static zs_mesh patch = {
        .vertices=4, .faces=1, .corners=4, .offset={0,4}, .index={0,1,2,3},
        .point={{0,0,0},{1,0,0},{1,1,1},{0,1,0}}
    };
    static zs_mesh fine;
    static zs_work work;
    zs_sample sample;
    if (!zs_refine(&patch,ZS_CATMARK,&work,&fine) ||
        !zs_limit(&fine,ZS_CATMARK,&work,0,&sample)) return 1;
    zs_vec p = sample.position;
    printf("%d quads, limit corner (%.9g, %.9g, %.9g)\n",fine.faces,p.x,p.y,p.z);
    return 0;
}
