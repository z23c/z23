// SPDX-License-Identifier: Apache-2.0
#include <zterrain/zterrain.h>
#include <inttypes.h>
#include <stdio.h>

int main(void)
{
    enum { N = 65, CELLS = (N - 1) * (N - 1) };
    static double h[N * N];
    static ztr_bounds nodes[(CELLS - 1) / 3];
    static ztr_patch patches[CELLS / 4];
    ztr_grid g = {h, N * N, N, 1};
    ztr_camera c = {{32, 100, 32}, 500, 2, NULL, 0};
    ztr_tree tree;
    ztr_hit hit;
    ztr_surface s;
    size_t count;
    if (!ztr_generate(g, 42, 6, 45) || !ztr_erode(g, 71, 2000) ||
        !ztr_build(&tree, g, nodes, (CELLS - 1) / 3) ||
        !ztr_select(&tree, c, patches, CELLS / 4, &count) ||
        !ztr_raycast(&tree, c.eye, (ztr_vec){0, -1, 0}, 500, &hit) ||
        !ztr_sample(g, hit.point.x, hit.point.z, &s)) {
        fputs("Terrain generation or ground query failed\n", stderr);
        return 1;
    }
    printf("digest %016" PRIx64 " patches %zu ground %.6f slope %.6f\n", ztr_digest(g), count,
           hit.point.y, s.slope);
    return 0;
}
