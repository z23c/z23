/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zautorig/zautorig.h"
#include <stdio.h>

/* Normalize a tiny Z-up stick figure and rig it. */
int main(void)
{
    static const float src[] = {
        0, 0, 180,    0, 0, 130,   0, 0, 95,
        80, 0, 145,   -80, 0, 145, 10, 0, 0,   -10, 0, 0,
    };
    enum { N = sizeof src / sizeof src[0] / 3 };
    const zar_norm_opts opts = { 1.78f, 0.0f, 1 };
    float pos[3 * N];
    zar_skeleton skel;
    zar_skin skin[N];

    if (zar_normalize_mesh(src, NULL, N, &opts, pos, NULL, NULL) != ZAR_OK ||
        zar_autorig_24(pos, N, &skel, skin) != ZAR_OK)
        return 1;
    for (int i = 0; i < N; ++i)
        printf("vertex %d: joint %u weight %.3f\n", i,
               (unsigned)skin[i].bone_idx[0], (double)skin[i].bone_w[0]);
    return 0;
}
