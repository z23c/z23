/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zrigidccd/zrigidccd.h"
#include <stdio.h>

int main(void)
{
    zrigidccd_body rod = {.kind=ZRIGIDCCD_CAPSULE, .rotation.w=1,
        .half_length=4, .radius=0.1, .omega.z=20};
    zrigidccd_body box = {.kind=ZRIGIDCCD_OBB, .rotation.w=1,
        .position.y=3, .half={5,0.2,1}};
    zrigidccd_result r;
    if (zrigidccd_sweep(&rod,&box,1,0,&r) != ZRIGIDCCD_HIT) return 1;
    printf("time %.12f  point (%.9f, %.9f, %.9f)  steps %u\n",
           r.time,r.point.x,r.point.y,r.point.z,r.iterations);
    return 0;
}
