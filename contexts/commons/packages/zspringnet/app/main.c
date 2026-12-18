/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zspringnet/zspringnet.h"
#include <inttypes.h>
#include <stdio.h>

int main(void)
{
    static zsn_work work;
    zsn_net s = {
        .count=2, .edges=1, .gravity={0,-9.81,0},
        .node={{.mode=ZSN_PIN},{.mass=1,.x={0,-1.125,0}}},
        .edge={{0,1,1,1e6,0.004}}
    };
    for (int i = 0; i < 60; ++i) {
        if (!zsn_step(&s,&work,1.0/30)) {
            fprintf(stderr,"Step %d failed\n",i);
            return 1;
        }
    }
    zsn_report r;
    if (!zsn_measure(&s,&work,&r)) return 1;
    printf("sag %.12g m  residual %.6g N  energy %.12g J  %016" PRIx64 "\n",
           -1-s.node[1].x.y,r.residual,r.energy,r.digest);
    return 0;
}
