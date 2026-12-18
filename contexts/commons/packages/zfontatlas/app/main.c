/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zfontatlas/zfontatlas.h"

#include <stdio.h>

int main(void)
{
    uint8_t src[16];
    uint8_t sdf[16];
    double dist[16];
    double scratch[16 + 3 * 4 + 1];
    int iv[4];
    zfa_sprite sp[2];
    zfa_rect rects[2];
    zfa_sky_node nodes[3];
    zfa_pack_info info;
    uint32_t nd = zfa_sdf_scratch_doubles(4, 4);
    uint32_t ni = zfa_sdf_scratch_ints(4, 4);
    int rc;
    for (int i = 0; i < 16; i++)
        src[i] = 0;
    src[5] = 255;
    src[6] = 255;
    src[9] = 255;
    src[10] = 255;
    rc = zfa_sdf_map(src, 4, 4, 128u, 2.0, dist, sdf, scratch, nd, iv, ni);
    if (rc)
        return 1;
    sp[0].id = 1;
    sp[0].w = 4;
    sp[0].h = 4;
    sp[1].id = 2;
    sp[1].w = 3;
    sp[1].h = 5;
    rc = zfa_skyline_pack(16, 16, 1, sp, 2, rects, nodes, 3, &info);
    if (rc || info.placed != 2)
        return 1;
    printf("zfontatlas %u %u\n", (unsigned)sdf[5], info.placed);
    return 0;
}
