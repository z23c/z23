/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zremesh/zremesh.h"
#include <inttypes.h>
#include <stdio.h>

int main(void)
{
    zr_mesh sheet = {.vertices = 5,
                     .faces = 4,
                     .p = {{0, 0, 0}, {1, 0, 0}, {1, 1, 0}, {0, 1, 0}, {.1, .3, 0}},
                     .f = {{{0, 1, 4}}, {{1, 2, 4}}, {{2, 3, 4}}, {{3, 0, 4}}}},
            out;
    zr_quality q;
    if (zremesh(&sheet, &out, &q, .4, 8, .5) != ZR_OK)
        return 1;
    printf("V=%u E=%u F=%u Euler=%d min_angle_rad=%.6f digest=%016" PRIx64 "\n", out.vertices,
           q.edges, out.faces, q.euler, q.min_angle_rad, q.digest);
    return 0;
}
