/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zsoftbody/zsoftbody.h"
#include <stdio.h>

int main(void)
{
    zs_node nodes[] = {{.x={0,2,0}}, {.x={0,1,0}, .inv_mass=1}};
    zs_work work[2];
    zs_rule spring = {.kind=ZS_STRETCH, .id={0,1}, .rest=1, .compliance=0.01};
    zs_world w = {.nodes=nodes, .count=2, .rules=&spring, .constraints=1,
                  .work=work, .capacity=2, .gravity={0,-9.81,0}, .damping=6};
    for (int i = 0; i < 300; ++i)
        if (!zs_step(&w,1.0/60,2,4)) return 1;
    zs_report e;
    if (!zs_measure(&w,&e)) return 1;
    printf("stretch %.6f  energy %.6f\n", 1-nodes[1].x.y, e.kinetic+e.potential);
    return 0;
}
