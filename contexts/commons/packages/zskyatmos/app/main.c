/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zskyatmos/zskyatmos.h"
#include <stdio.h>

int main(void)
{
    static zsky_tables tables;
    if (!zsky_build(&tables,sizeof tables)) return 1;
    const double heights[] = {0,30000,100000};
    for (int i=0; i<3; ++i) {
        zsky_vec view = {1,0,-heights[i]/500000};
        zsky_vec sun = {0,1,0.035};
        zsky_result sky;
        if (!zsky_view(&tables,heights[i],view,sun,3e6,true,&sky)) return 1;
        printf("%.0f m  path %.2f km  RGB %.7f %.7f %.7f\n", heights[i],
               sky.path_m/1000,sky.light.c[0],sky.light.c[1],sky.light.c[2]);
    }
    return 0;
}
