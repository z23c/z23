/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "znoise/znoise.h"

#include <stdio.h>

int main(void)
{
    const struct zns_fbm_cfg cfg = {246, 5, 0.75f, 2, 0.5f, ZNS_FRACTAL_FBM};
    float grid[16 * 48];
    if (!zns_fill_grid2(&cfg, -2, -1, 0.125, 48, 16, grid)) return 1;
    for (int j = 0; j < 16; ++j) {
        for (int i = 0; i < 48; ++i) {
            float n = grid[j * 48 + i];
            int shade = (int)(5 + 14 * n);
            putchar(" .:-=+*#%@"[shade < 0 ? 0 : shade > 9 ? 9 : shade]);
        }
        putchar('\n');
    }
    float p2, p3, warped;
    struct zns_worley w;
    if (!zns_perlin2(cfg.seed, 0.25, -0.75, &p2) ||
        !zns_perlin3(cfg.seed, 0.25, -0.75, 0.5, &p3) ||
        !zns_worley2(cfg.seed, 0.25, -0.75, &w) ||
        !zns_domain_warp2(&cfg, 0.25, -0.75, 2, &warped)) return 1;
    printf("Perlin %.6f / %.6f  Worley %.6f / %.6f  cell %lu  warped %.6f\n",
           p2, p3, w.f1, w.f2, (unsigned long)w.cell_id, warped);
    return ferror(stdout) ? 1 : 0;
}
