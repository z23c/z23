/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zmagnet/zmagnet.h"
#include <stdio.h>

int main(void)
{
    zm_vec b, v = {5,0,0};
    if (!zm_coil(0.1,0.2,10000,(zm_vec){0},&b) ||
        !zm_brake(&v,b,0.01,5.8e7,0.002,1,0.5)) return 1;
    printf("Center field %.6g T, plate speed after 0.5 s %.6g m/s\n",b.z,v.x);
    return 0;
}
