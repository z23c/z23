/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zradiance/zradiance.h"
#include <math.h>
#include <stdio.h>

static zr_sample disk(zr_vec p, zr_vec d, void *context)
{
    (void)d;
    (void)context;
    double gap = hypot(p.x-4,p.y)-1;
    if (gap < 1e-6) return (zr_sample){1,5,1};
    return (zr_sample){gap,0,0};
}

int main(void)
{
    zr_scene scene = {2,2,64,256,5,1,1,0.5,2,0,{0,-1,0},disk,NULL};
    zr_ray rays[1088];
    if (!zr_solve(&scene,rays,1088)) return 1;
    for (size_t i = 0; i < scene.nx; ++i) {
        double value;
        if (!zr_integrate(&scene,rays,1088,0,i,(zr_vec){1,0,0},&value)) return 1;
        printf("probe %zu  diffuse %.6f\n",i,value);
    }
    return 0;
}
