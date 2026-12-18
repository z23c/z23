/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zbeamfem/zbeamfem.h"
#include <stdio.h>

int main(void)
{
    zb_node nodes[] = {{.restraints=ZB_FIXED}, {.xyz={3}, .load={0,-1000}}};
    zb_member beam = {.b=1, .E=210e9, .G=80e9, .A=0.003, .J=1e-6,
                      .Iy=4e-6, .Iz=8e-6, .cy=0.08, .cz=0.04,
                      .K=2, .yield=250e6};
    double u[216];
    zb_result r;
    zb_status status = zb_solve(nodes, 2, &beam, 1, u, 216, &r, 1);
    if (status != ZB_OK) {
        fprintf(stderr, "Frame solve failed (%d)\n", (int)status);
        return 1;
    }
    printf("Tip %.6f mm, root %.3f Nm, yield ratio %.6f, buckling ratio %.6f\n",
           u[7]*1000, r.end[5], r.yield_ratio, r.buckling_ratio);
    return 0;
}
