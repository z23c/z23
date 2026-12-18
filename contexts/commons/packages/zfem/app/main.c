// SPDX-License-Identifier: Apache-2.0
#include "zfem/zfem.h"
#include <inttypes.h>
#include <stdio.h>

int main(void)
{
    const zfem_vec rest[] = {{0,0,0},{1,0,0},{0,1,0},{0,0,1}};
    zfem_tet tet;
    zfem_node nodes[4];
    zfem_work work[4];
    zfem_pair pair;
    zfem_response result;
    zfem_options o = {.dt=0.001, .iterations=8, .floor_z=-2, .material={20000,0.45}};
    if (!zfem_prepare(&tet,rest,4,(size_t[]){0,1,2,3}))
        return 1;
    for (int i = 0; i < 4; ++i)
        nodes[i] = (zfem_node){.position=rest[i],.mass=1};
    nodes[3].position.z = -1;
    if (!zfem_step(nodes,4,&tet,1,o,work,&pair))
        return 1;
    zfem_vec x[4];
    for (int i = 0; i < 4; ++i)
        x[i] = nodes[i].position;
    if (!zfem_evaluate(&result,&tet,x,o.material))
        return 1;
    printf("J -1 -> %.12g, energy %.12g, digest %016" PRIx64 "\n",
           result.J,result.energy,zfem_digest(nodes,4));
    return result.J > 0.95 ? 0 : 1;
}
