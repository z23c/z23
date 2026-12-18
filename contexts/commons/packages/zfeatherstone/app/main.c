/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zfeatherstone/zfeatherstone.h"
#include <stdio.h>

int main(void)
{
    zf_model m = {.count=1, .gravity={{0,-9.81,0}}, .body={{
        .parent=-1, .kind=ZF_REVOLUTE, .axis={{0,0,1}},
        .mass=1, .moments={{0.1,0.1,0.1}}, .com={{0,-0.5,0}}, .kd=0.2
    }}};
    zf_work w;
    zf_joints tau = {};
    zf_state s = {.q={{1}}}, next;
    for (int i = 0; i < 1000; ++i) {
        if (!zf_rk4(&m,&s,&tau,0.001,&w,&next)) return 1;
        s = next;
    }
    printf("t=1 angle=%.8f speed=%.8f\n",s.q.x[0],s.qd.x[0]);
    return 0;
}
