/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zccd/zccd.h"
#include <stdio.h>

int main(void)
{
    zccd_body ball={.radius=0.02,.velocity={1000,0,0}};
    zccd_body wall={.kind=ZCCD_BOX,.half={0.005,2,2},.center={5,0,0}};
    zccd_frame frame;
    if (zccd_step(&ball,&wall,1.0/60,1,0,0.5,&frame)!=ZCCD_HIT) return 1;
    printf("Impact at %.9f s, final position %.6f m, speed %.2f m/s\n",
           frame.contact.time,frame.center[0].x,-frame.velocity[0].x);
    return 0;
}
