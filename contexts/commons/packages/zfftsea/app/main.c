/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zfftsea/zfftsea.h"
#include <stdio.h>

int main(void)
{
    enum { N=16, AREA=N*N };
    static sea_point points[AREA];
    static sea_complex scratch[SEA_PLANES*AREA];
    sea_buffers buffers={points,AREA,scratch,SEA_PLANES*AREA};
    sea_config c={N,64,9.81,8,0.3,1,1,0.8,42,SEA_JONSWAP};
    sea_box box={{4,3,1},500,1000,c.gravity,3,0.2,8};
    sea_body boat={.q={1}};
    sea_water water={points,AREA,N,c.length};
    for (int i=0;i<200;++i) {
        if (!sea_frame(c,i*0.02,buffers) || !sea_step(&boat,box,water,0.02)) return 1;
        if (i%25==0)
            printf("t %.2f msl height %.5f hull %.5f foam %d\n",
                   i*0.02,points[0].displacement.z,boat.position.z,(int)points[0].foam);
    }
    return 0;
}
