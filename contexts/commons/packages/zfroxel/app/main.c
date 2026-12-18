// SPDX-License-Identifier: Apache-2.0
#include "zfroxel/zfroxel.h"
#include <inttypes.h>
#include <stdio.h>

int main(void)
{
    zfrx_grid grid = {3,1,64,0.5,25};
    zfrx_cell cells[192];
    zfrx_light spot = {ZFRX_SPOT, {0,0,0}, {0,0,1}, {120,90,60}, 0.95};
    zfrx_scene scene = {.density=0.08, .scale_height=20, .albedo=0.9,
                        .forward_g=0.6, .backward_g=-0.3, .forward_weight=0.8,
                        .lights=&spot, .light_count=1};
    zfrx_ray center, edge;
    uint64_t digest;
    if (!zfrx_inject(grid, scene, (zfrx_history){0}, cells, 192) ||
        !zfrx_integrate(grid, cells, 192, 1, 0, &center) ||
        !zfrx_integrate(grid, cells, 192, 0, 0, &edge) ||
        !zfrx_digest(cells, 192, &digest)) {
        fputs("Could not render fog volume\n", stderr);
        return 1;
    }
    printf("center %.9f edge %.9f T %.9f digest %016" PRIx64 "\n",
           center.inscatter.x, edge.inscatter.x, center.transmittance, digest);
    return center.inscatter.x > edge.inscatter.x ? 0 : 1;
}
