/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zikchain/zikchain.h"
#include <inttypes.h>
#include <stdio.h>

int main(void)
{
    zik_node tree[] = {
        { .position={0,0,0} },
        { .position={0,0,1} },
        { .parent=1, .position={1,0,1}, .driven=true, .target={0.8,0.6,1} },
        { .parent=1, .position={-1,0,1}, .driven=true, .target={-0.8,0.6,1} }
    };
    zik_result r;
    if (!zik_fabrik(tree,4,4,100,1e-10,&r)) return 1;
    printf("Tree residual %.12g  pose %016" PRIx64 "\n",r.residual,r.digest);
    zik_joint arm[4];
    for (int i = 0; i < 4; ++i)
        arm[i] = (zik_joint){.axis={0,0,1}, .link={1,0,0}, .low=-3, .high=3};
    zik_goal g = {.position={3,1,0}, .orientation={.w=1}, .orientation_weight=1,
                  .damping=0.05, .steps=100, .tolerance=1e-10};
    if (!zik_dls(arm,4,4,&g,&r)) return 1;
    printf("Arm residual %.12g  pose %016" PRIx64 "\n",r.residual,r.digest);
    return 0;
}
