/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zsplineik/zsplineik.h"
#include <stdio.h>

int main(void)
{
    zsi_vec up = {0,0,1};
    zsi_cubic path = {{0,0,0},{3,1,1},{3,4,0},{3,-2,2}};
    zsi_span table[1];
    double bones[] = {0.9,0.8,0.7,0.6};
    zsi_joint tail[5];
    if (!zsi_build(&path,1,table,1) || !zsi_chain(table,1,bones,4,up,0.8,tail,5))
        return 1;
    printf("Spine length %.9f\n",table[0].end);
    for (size_t i = 0; i < 5; ++i) {
        zsi_frame f = tail[i].frame;
        printf("%zu  position (% .5f % .5f % .5f)  normal (% .5f % .5f % .5f)\n",
               i,f.p.x,f.p.y,f.p.z,f.n.x,f.n.y,f.n.z);
    }
    return 0;
}
