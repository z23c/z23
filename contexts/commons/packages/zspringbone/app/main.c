/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zspringbone/zspringbone.h"
#include <stdio.h>

int main(void)
{
    zsb_chain chain;
    zsb_bone bone = {{1,0,0},0.2,1.2};
    zsb_bone tail[] = {bone,bone,bone};
    zsb_frame frame = {.parent.w=1,.dt=1.0/120,.gravity={0,-9.81,0},
                       .drag=8,.stiffness=25,.wind={0,0,4},.frequency=3,
                       .inertia=0.6,.max_lag=0.05};
    zsb_body shoulder = {{0.3,-0.2,-0.2},{0.3,-0.2,0.2},0.14};
    if (zsb_init(&chain,frame.parent,tail,3)!=ZSB_OK) return 1;
    for (int i=0; i<240; ++i) {
        frame.time = i*frame.dt;
        frame.parent.origin.x = 0.02*frame.time;
        if (zsb_step(&chain,&frame,&shoulder,1)!=ZSB_OK) { fprintf(stderr,"blocked %d\n",i); return 1; }
    }
    zsb_vec tip = chain.point[3];
    printf("Tip %.6f %.6f %.6f\n",tip.x,tip.y,tip.z);
    return 0;
}
