/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zbowllane/zbowllane.h"
#include <inttypes.h>
#include <stdio.h>

int main(void)
{
    static zb_lane lane;
    static zb_sample path[1001];
    zb_design design={.radius=.108,.shell=.005,.filler=1250,.cover_density=1400,
                      .axes={.055,.043,.032},.core_density=3100,.count=1,
                      .holes={{{0,0,.09},{0,0,1},.009,.036}}};
    zb_launch shot={{0,-.235,.108},{8,-.34,0},{-27,31,9}};
    zb_ball ball;
    zb_result result;
    if (!zb_build(&design,&ball) || !zb_oil(&lane,ZB_SPORT,12.192,1) ||
        !zb_throw(&ball,&lane,&shot,path,1001,&result)) {
        fputs("Could not simulate the throw.\n",stderr);
        return 1;
    }
    printf("Mass %.3f kg   RG spread %.3f mm   Axis migration %.3f rad\n",
           ball.mass,1000*ball.differential,path[result.count-1].flare);
    printf("Entry %.2f degrees at %.3f m   Pins %u   Digest %016" PRIx64 "\n",
           result.angle,result.entry_y,result.fallen,result.digest);
    return 0;
}
