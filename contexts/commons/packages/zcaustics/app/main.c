/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zcaustics/zcaustics.h"
#include <math.h>
#include <stdio.h>

static int channel(double value)
{
    return (int)(255*sqrt(fmax(0,fmin(1,value))));
}

int main(void)
{
    enum { W = 256, N = ZC_LIMIT };
    static zc_hit hits[N];
    static zc_grid grid;
    static zc_pixel pixels[W*W];
    zc_scene scene = {ZC_WATER,ZC_WAVE,1,3,.22,380,780,1};
    zc_image image = {1.6,W,24,ZC_EPANECHNIKOV};
    if (!zc_emit(&scene,N,hits,N) || !zc_render(&image,hits,N,&grid,pixels,W*W))
        return 1;
    printf("P3\n%d %d\n255\n",W,W);
    for (int i = 0; i < W*W; ++i) {
        zc_pixel p = pixels[i];
        printf("%d %d %d\n",channel(p.r),channel(p.g),channel(p.b));
    }
    return ferror(stdout) ? 1 : 0;
}
