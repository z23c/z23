/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zgjk/zgjk.h"
#include <stdio.h>

int main(void)
{
    zgjk_shape a = {.kind=ZGJK_SPHERE,.rotation.w=1,.radius=1};
    zgjk_shape b = {.kind=ZGJK_BOX,.rotation.w=1,.center.x=4,.half={1,1,1}};
    zgjk_result r;
    if (zgjk_cast(&a,&b,(zgjk_vec){5,0,0},&r) != ZGJK_OK) return 1;
    printf("Impact at %.9f, contact x = %.9f\n",r.time,r.a.x);
    return 0;
}
