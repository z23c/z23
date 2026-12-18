/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zmeshpack/zmeshpack.h"

#include <stdio.h>

int main(void)
{
    struct zmp_aabb box = {-1.f, -1.f, -1.f, 1.f, 1.f, 1.f};
    struct zmp_vec3 pos[3] = {
        {0.f, 0.f, 0.f}, {1.f, 0.f, 0.f}, {0.f, 1.f, 0.f}
    };
    struct zmp_vec3 nrm[3] = {
        {0.f, 0.f, 1.f}, {0.f, 0.f, 1.f}, {0.f, 0.f, 1.f}
    };
    struct zmp_vec3 op[3];
    struct zmp_vec3 on[3];
    struct zmp_aabb ob;
    uint32_t ix[3] = {0u, 1u, 2u};
    uint32_t oi[3];
    uint32_t vc = 0;
    uint32_t ic = 0;
    uint8_t dst[128];
    size_t n = 0;
    if (zmp_pack(&box, pos, nrm, 3, ix, 3, dst, sizeof dst, &n) != ZMP_OK)
        return 1;
    if (zmp_unpack(dst, n, &ob, op, 3, on, 3, oi, 3, &vc, &ic) != ZMP_OK)
        return 1;
    if (vc != 3u || ic != 3u) return 1;
    if (oi[0] != 0u || oi[1] != 1u || oi[2] != 2u) return 1;
    printf("%u\n", (unsigned)n);
    return 0;
}
