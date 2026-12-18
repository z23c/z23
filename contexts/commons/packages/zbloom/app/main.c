/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zbloom/zbloom.h"
#include <stdio.h>

int main(void)
{
    double image[64] = {[27]=10000, [28]=12}, light[64], scratch[21], psf[81];
    zbloom_plane src = {image,8,8,64}, dst = {light,8,8,64};
    zbloom_lens lens = {.blades=6, .scale=2, .dispersion=.08, .ghost_x=1};
    if (!zbloom_bright(src,dst,4,1) || !zbloom_chain(dst,scratch,21,3,.85,true))
        return 1;
    printf("Bloom at adjacent pixel %.8f\n", light[26]);
    for (int c = -1; c <= 1; ++c) {
        if (!zbloom_glare((zbloom_plane){psf,9,9,81},lens,c)) return 1;
        printf("Band %+d central intensity %.8f\n", c, psf[40]);
    }
    return 0;
}
