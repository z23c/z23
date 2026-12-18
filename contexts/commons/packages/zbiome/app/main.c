/* SPDX-License-Identifier: Apache-2.0 */
#include "zbiome/zbiome.h"

#include <inttypes.h>
#include <stdio.h>

int main(void)
{
    const struct zbio_world_cfg cfg = {243, 256, -0.1f, 0.25f, 0.91f};
    enum zbio_kind grid[64 * 32];
    uint32_t counts[ZBIO_COUNT];
    if (!zbio_sample_region(&cfg, -1024, -512, 32, 64, 32, grid, counts))
        return 1;

    const char symbols[] = "~.DSgFRTt^=";
    uint64_t hash = UINT64_C(14695981039346656037);
    for (unsigned i = 0; i < 64 * 32; ++i) {
        putchar(symbols[grid[i]]);
        if (i % 64 == 63)
            putchar('\n');
        hash = (hash ^ grid[i]) * UINT64_C(1099511628211);
    }
    for (int i = 0; i < ZBIO_COUNT; ++i)
        printf("%c %4" PRIu32 "\n", symbols[i], counts[i]);
    printf("FNV-1a-64 %016" PRIx64 "\n", hash);

    struct zbio_point path[] = {{0,12},{12,20},{32,15}}, trees[256];
    struct zbio_knot knots[3];
    struct zbio_road road;
    size_t cells[46*46], active[256], count;
    struct zbio_scatter scatter = {.max={32,32}, .min_dist=1, .seed=535,
                                   .roads=&road, .road_count=1};
    if (!zbio_road_init(&road,path,3,1,1,knots) ||
        !zbio_scatter_points(&scatter,trees,256,active,cells,46*46,&count))
        return 1;
    printf("%zu trees, digest %016" PRIx64 "\n", count, zbio_digest(trees,count));
    return count ? 0 : 1;
}
