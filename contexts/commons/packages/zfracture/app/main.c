// SPDX-License-Identifier: Apache-2.0
#include <inttypes.h>
#include <stdio.h>
#include <zfracture/zfracture.h>
int main(void) {
    static zfr_mesh wall;
    const double lo[] = {0, 0, 0}, hi[] = {4, 3, .5}, p[] = {12, 0, 0};
    zfr_vec sites[16];
    zfr_graph g = {.count = 16};
    for (unsigned i = 0; i < 16; i++) {
        sites[i] = (zfr_vec){{i % 4 + .5, (i / 4 + .5) * .75, .25}};
        if (i < 4)
            g.flags[i] = ZFR_ANCHORED;
        else
            g.bond[g.bonds++] = (zfr_bond){i - 4, i, i == 4 ? 100 : 2000, false};
    }
    if (!zfr_partition(lo, hi, sites, 16, 2400, &wall) || !zfr_impact(&wall, &g, 4, p, .01)) {
        fputs("Wall fracture failed\n", stderr);
        return 1;
    }
    double volume = 0;
    unsigned detached = 0;
    for (unsigned i = 0; i < wall.count; i++) {
        volume += wall.cell[i].volume;
        detached += g.detached[i];
    }
    printf("%u cells, %.9f m^3, %u detached, digest %016" PRIx64 "\n", wall.count, volume, detached,
           zfr_digest(&wall));
    return detached == 3 ? 0 : 1;
}
