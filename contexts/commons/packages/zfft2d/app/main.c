/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zfft2d/zfft2d.h"
#include <inttypes.h>
#include <stdio.h>

int main(void)
{
    enum { n = 16, count = n*n };
    zfft2d_complex initial[count], h[count];
    zfft2d_sample surface[count];
    zfft2d_sea sea = {64,9.81,10,4,0.0001};
    uint64_t digest;
    if (!zfft2d_phillips(initial,count,n,sea,42) ||
        !zfft2d_evolve(initial,h,count,n,sea.patch,sea.gravity,1.25) ||
        !zfft2d_surface(h,initial,surface,count,n,sea.patch,-1) ||
        !zfft2d_digest(surface,count,n,&digest)) return 1;
    printf("height %.6f normal (%.6f, %.6f, %.6f) foam %.6f digest %016" PRIx64 "\n",
           surface->height,surface->nx,surface->ny,surface->nz,surface->foam,digest);
    return 0;
}
