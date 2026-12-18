/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zmips/zmips.h"

#include <stdio.h>

int main(void)
{
    uint8_t src[16] = {
        0, 0, 0, 255, 255, 255, 255, 255,
        255, 255, 255, 255, 0, 0, 0, 255
    };
    uint8_t dst[4];
    float scratch[128];
    struct zmips_image in, out;
    struct zmips_params p;
    struct zmips_layout lay;
    size_t need = 0;
    in.width = 2;
    in.height = 2;
    in.format = ZMIPS_RGBA8;
    in.texels = src;
    out.width = 1;
    out.height = 1;
    out.format = ZMIPS_RGBA8;
    out.texels = dst;
    p.filter = ZMIPS_FILTER_BOX;
    p.wrap = ZMIPS_WRAP_CLAMP;
    p.space = ZMIPS_SPACE_SRGB;
    p.alpha_cutoff = 0.f;
    p.kaiser_beta = 0.f;
    p.coverage_target = -1.f;
    if (zmips_scratch_bytes(2, 2, 1, 1, &need) != ZMIPS_OK) return 1;
    if (need > sizeof scratch) return 1;
    if (zmips_downsample(&in, &out, &p, scratch, need) != ZMIPS_OK) return 1;
    if (zmips_layout(7, 5, ZMIPS_RGBA8, &lay) != ZMIPS_OK) return 1;
    printf("%u %u %u\n", dst[0], lay.count, lay.level[1].width);
    if (dst[0] != 188) return 1;
    if (lay.count != 3 || lay.level[1].width != 3) return 1;
    if (lay.level[1].height != 2 || lay.level[2].width != 1) return 1;
    return 0;
}
