// SPDX-License-Identifier: Apache-2.0
#include "zpostfx/zpostfx.h"
#include <inttypes.h>
#include <stdio.h>

int main(void)
{
    const float depth[3] = {2, 2, 1};
    const float normals[3][3] = {{0,0,1}, {0,0,1}, {0,0,1}};
    zpfx_view view = {depth, normals, 3, 1, 1, 8, 1};
    double ao, bounce;
    if (!zpfx_gtao(&view, 1, 0, &ao) || !zpfx_multibounce(ao, 0.4, &bounce))
        return 1;
    zpfx_rgb mapped[3], sdr[3], hdr[3];
    float gray[3], sharp[3];
    for (size_t i = 0; i < 3; ++i) {
        double l = (0.25 + i * i) * bounce;
        if (!zpfx_tonemap((zpfx_rgb){l,l,l}, 1, 4, ZPFX_TONE_FILMIC, &mapped[i]))
            return 1;
        gray[i] = (float)mapped[i].r;
    }
    if (!zpfx_sharpen_adaptive(gray, sharp, 3, 1, 0.6))
        return 1;
    for (size_t i = 0; i < 3; ++i)
        mapped[i] = (zpfx_rgb){sharp[i], sharp[i], sharp[i]};
    uint64_t digest;
    if (!zpfx_output(mapped, sdr, 3, ZPFX_SRGB, 100) ||
        !zpfx_output(mapped, hdr, 3, ZPFX_HDR10, 1000) ||
        !zpfx_digest(hdr, 3, &digest))
        return 1;
    printf("AO %.6f sRGB %.6f PQ %.6f digest %016" PRIx64 "\n",
           ao, sdr[1].r, hdr[1].r, digest);
    return 0;
}
