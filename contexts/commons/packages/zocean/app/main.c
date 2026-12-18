/* SPDX-License-Identifier: Apache-2.0 */
#include "zocean/zocean.h"
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

enum { N = 64, CELLS = N*N };
static zoc_surface ocean[CELLS];
static zoc_complex scratch[2*CELLS];

static bool report(double wind)
{
    zoc_ocean o = {256, wind, 0, 0.003, 0.1, -2, 521};
    zoc_surface ship;
    if (!zoc_ocean_build(&o, N, 7, ocean, scratch) ||
        !zoc_ocean_sample(ocean, N, o.length, 33, -21, &ship))
        return false;
    double energy = 0;
    size_t folds = 0;
    for (size_t i = 0; i < CELLS; ++i) {
        energy += ocean[i].height * ocean[i].height;
        folds += ocean[i].jacobian < 0;
    }
    printf("wind %.0f m/s  Hs %.6f m  folds %zu  buoy %.6f m  digest %016" PRIx64 "\n",
           wind, 4 * sqrt(energy / CELLS), folds, ship.height, zoc_digest(ocean, CELLS));
    return true;
}

int main(void)
{
    zoc_cloud sky = {1000, 2200, 4096, 0.75, 0.8, 0.003, 0.00002, {1, 2, 0}, 521};
    zoc_light light;
    if (!report(5) || !report(18) ||
        !zoc_cloud_march(&sky, (zoc_vec3){0}, sky.sun, 3000, 96, &light)) {
        fputs("Ocean or cloud evaluation failed\n", stderr);
        return 1;
    }
    printf("radiance %.8f  transmittance %.8f\n", light.radiance, light.transmittance);
    return 0;
}
