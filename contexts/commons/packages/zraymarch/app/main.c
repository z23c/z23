/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zraymarch/zraymarch.h"
#include <stdio.h>

static double field(const void *context, zr_vec p)
{
    const zr_shape *parts = context;
    return zr_csg(zr_sdf(parts[0],p), zr_sdf(parts[1],p), ZR_UNION, ZR_POLY, 0.4).distance;
}

int main(void)
{
    const zr_shape parts[] = {
        {.kind=ZR_SPHERE, .center={-0.6,0,0}, .radius=1, .scale=1},
        {.kind=ZR_CAPSULE, .center={0.6,0,0}, .extent.y=0.5, .radius=0.8, .scale=1}
    };
    zr_scene scene = {field,parts};
    for (int y = 12; y >= -12; --y) {
        for (int x = -30; x <= 30; ++x) {
            zr_ray ray = {{x/16.0,y/8.0,-4},{0,0,1},0,8,1e-5,2048};
            zr_hit h = zr_trace(scene,ray,1.5);
            if (h.status == ZR_MISS) {
                putchar(' ');
                continue;
            }
            if (h.status != ZR_HIT) return 1;
            zr_vec n = zr_normal(scene,h.point,1e-5);
            double light = 0.5 + 0.25*(n.y-n.x-n.z);
            if (!(light >= 0 && light <= 1)) return 1;
            putchar(" .:-=+*#%@"[(int)(9*light)]);
        }
        putchar('\n');
    }
    return 0;
}
