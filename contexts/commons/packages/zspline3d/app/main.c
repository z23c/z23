/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zspline3d/zspline3d.h"
#include <stdio.h>

int main(void)
{
    zs_vec points[] = {{0,0,0},{1,2,0},{4,1,1},{7,0,2},{9,3,1}};
    zs_curve rail = {points,5,ZS_CENTRIPETAL,false,NULL,NULL};
    zs_node nodes[256];
    zs_table path = zs_build(rail,nodes,256,1e-10);
    if (!path.count) return 1;
    double length = nodes[path.count-1].s;
    zs_frame frame = zs_start(zs_eval(rail,0).d1,(zs_vec){0,0,1});
    for (int i=0; i<=16; ++i) {
        double s = length*i/16;
        zs_sample a = zs_eval(rail,zs_inverse(path,s));
        frame = zs_transport(frame,a.d1);
        if (!a.ok || !frame.ok) return 1;
        printf("s %.5f  position %.5f %.5f %.5f  up %.5f %.5f %.5f\n",
               s,a.p.x,a.p.y,a.p.z,frame.normal.x,frame.normal.y,frame.normal.z);
    }
    return 0;
}
