// SPDX-License-Identifier: Apache-2.0
#include "zshallow/zshallow.h"
#include <inttypes.h>
#include <stdio.h>

int main(void)
{
    enum { n = 32, count = n * n };
    double bed[count] = {0};
    zshw_cell cells[count], scratch[count];
    zshw_grid g = {n, n, 0.25, 9.81, bed, cells};
    for (size_t i = 0; i < count; ++i)
        cells[i] = (zshw_cell){1, 0, 0};
    if (!zshw_wake(&g, 3, 4, 1, 0.8, 0))
        return 1;
    for (int i = 0; i < 40; ++i)
        if (!zshw_step(&g, 0.02, scratch, count))
            return 1;
    zshw_surface s;
    if (!zshw_sample(&g, 5, 4, &s))
        return 1;
    printf("volume %.12g m^3, surface %.9g m, digest %016" PRIx64 "\n",
           zshw_volume(&g), s.eta, zshw_digest(&g));
    return 0;
}
