/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zmipgen/zmipgen.h"

#include <stdio.h>

int main(void)
{
    uint8_t src[16] = {
        0, 0, 0, 255, 255, 255, 255, 255,
        255, 255, 255, 255, 0, 0, 0, 255
    };
    uint8_t dst[4] = {0, 0, 0, 0};
    float scratch[64];
    struct zmip_view in, out;
    struct zmip_params params;
    size_t need;
    in.width = 2;
    in.height = 2;
    in.format = ZMIP_FORMAT_RGBA8;
    in.texels = src;
    out.width = 1;
    out.height = 1;
    out.format = ZMIP_FORMAT_RGBA8;
    out.texels = dst;
    params.filter = ZMIP_FILTER_BOX;
    params.transfer = ZMIP_TRANSFER_SRGB;
    params.alpha_cutoff = 0.f;
    params.kaiser_beta = 0.f;
    need = zmip_scratch_bytes(2, 2, 1, 1);
    if (need == 0 || need > sizeof scratch) return 1;
    if (!zmip_downsample(&in, &out, &params, scratch, need)) return 1;
    printf("%u\n", dst[0]);
    if (dst[0] != 188) return 1;
    return 0;
}
