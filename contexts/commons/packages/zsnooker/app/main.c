/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zsnooker/zsnooker.h"
#include <stdio.h>

int main(void)
{
    zs_table table;
    zs_layout rack;
    zs_cue cue={3,0,0.12,0.08,0.1,0.54,0.01,0.75};
    if (!zs_preset(ZS_NINE,&table) || !zs_rack(ZS_NINE,&rack) ||
        !zs_strike(&rack.ball[0],table,cue)) return 1;
    double elapsed=0;
    static const char *const names[]={"limit","phase","pair","rail","jaw","drop"};
    for (int i=0;i<256;i++) {
        zs_event event;
        if (!zs_next(&rack,ZS_NINE,2,&event)) return 1;
        elapsed+=event.time;
        if (i>0 && event.time<1e-7) continue;
        printf("%.8f s  %s  %u %u  cue (%.6f, %.6f)\n",
               elapsed,names[event.kind],event.a,event.b,rack.ball[0].p.x,rack.ball[0].p.y);
        if (elapsed>=1 || event.kind==ZS_TIME) break;
    }
    return 0;
}
