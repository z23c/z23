/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zsnowterrain/zsnowterrain.h"
#include <assert.h>
#include <math.h>
#include <string.h>

enum { W = 17, N = W*W };
static uint64_t mass(zst_grid g)
{
    uint64_t total = 0;
    for (unsigned i = 0; i < N; ++i)
        total += g.cells[i].loose_um;
    return total;
}

static void snow(int direction)
{
    zst_cell cells[N];
    for (unsigned i = 0; i < N; ++i)
        cells[i] = (zst_cell){300000, 0, 120};
    zst_grid g = {W, W, cells};
    uint64_t start = mass(g);
    assert(zst_plow(g, 8, 4, 3, 13, direction * 30, 60000));
    assert(start == mass(g));
    zst_cell *row = cells + 8*W;
    assert(row[8].loose_um == 60000);
    assert(row[8+5*direction].loose_um == 1920000);
    assert(row[8-5*direction].loose_um == 840000);
    assert(row[13].wetness == 120);
    assert(cells[3*W+8+4*direction].loose_um == 60000);
    assert(cells[3*W+8-4*direction].loose_um == 300000);
    assert(zst_drive(g, 8, 2, 1, 0, 16, 128));
    double rut = zst_height(row[6]);
    assert(rut < 0.06 && zst_height(row[10]) < 0.06 && !row[8].compaction);
    assert(row[6].compaction != row[7].compaction);
    uint8_t a[8+6*N], b[sizeof a];
    assert(zst_save(g, a, sizeof a));
    memset(cells, 0, sizeof cells);
    assert(!zst_load(g, a, sizeof a - 1));
    assert(zst_load(g, a, sizeof a));
    assert(zst_save(g, b, sizeof b) && !memcmp(a, b, sizeof a));
    assert(zst_height(row[6]) == rut);
    assert(zst_drive(g, 8, 2, 1, 16, 0, 128));
    assert(zst_height(row[6]) < rut && mass(g) == start);
    row[3].loose_um = UINT32_MAX;
    assert(zst_save(g, a, sizeof a));
    assert(!zst_plow(g, 8, 4, 3, 13, 30, 0));
    assert(!zst_plow(g, 8, 4, 0, 16, 30, 0));
    assert(zst_save(g, b, sizeof b) && !memcmp(a, b, sizeof a));
}

int main(void)
{
    snow(1);
    snow(-1);
    zst_cell cells[9] = {0};
    for (unsigned i = 0; i < 9; ++i)
        cells[i].loose_um = (i % 3) * 1000000;
    zst_grid g = {3, 3, cells};
    zst_surface s;
    assert(zst_sample(g, 1, 1, 1, &s));
    assert(fabs(s.nx + sqrt(0.5)) < 1e-12 && s.ny == -s.nx && !s.nz && !s.curvature);
    cells[4].loose_um = 0;
    assert(zst_sample(g, 1, 1, 1, &s) && s.curvature == 4);
    assert(!zst_sample(g, 3, 0, 1, &s));
    return 0;
}
