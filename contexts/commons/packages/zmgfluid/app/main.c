/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zmgfluid/zmgfluid.h"
#include <inttypes.h>
#include <stdio.h>

int main(void)
{
    enum { N = 33 };
    static double work[5*N*N], faces[2*N*(N+1)];
    zmg_grid g = {N, 2, 1.0/(N-1), ZMG_NEUMANN};
    for (int i = 0; i < N*(N+1); ++i) {
        faces[i] = (i%(N+1) - N*0.5)*g.dx;
        faces[N*(N+1)+i] = (i/N - N*0.5)*g.dx;
    }
    zmg_result r = zmg_project(g, (zmg_buffer){work, 5*N*N},
                               (zmg_buffer){faces, 2*N*(N+1)}, 40, 1e-10);
    printf("cycles %u  L2 %.6g  Linf %.6g  pressure %016" PRIx64 "\n",
           r.cycles, r.l2, r.linf, r.digest);
    return r.status != ZMG_OK;
}
