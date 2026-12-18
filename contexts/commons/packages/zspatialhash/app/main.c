/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zspatialhash/zspatialhash.h"
#include <inttypes.h>
#include <stdio.h>

static void show(uint32_t i, uint32_t j, void *context)
{
    (void)context;
    printf("(%" PRIu32 ", %" PRIu32 ")\n", i, j);
}

int main(void)
{
    const zsh_point points[] = {{-1,0,0}, {0,0,0}, {0,0.5,0}, {0,0,3}};
    zsh_bucket buckets[2];
    uint32_t ids[4];
    zsh_grid grid;
    if (!zsh_build(&grid, points, 4, 1, buckets, 2, ids, 4)) return 1;
    zsh_result pairs = zsh_pairs(&grid, 1, show, NULL);
    printf("load %.2f collisions %" PRIu32 " pairs %" PRIu64 " digest %016" PRIx64 "\n",
           grid.load_factor, grid.collisions, pairs.count, pairs.digest);
    return !pairs.ok;
}
