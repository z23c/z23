/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zshoreline/zshoreline.h"

#include <stdio.h>

int main(void)
{
    const double bed[] = {-2, -1, 0, 1, 2, -2, -1, 0, 1, 2, -2, -1, 0, 1, 2};
    const zsh_terrain tile = {bed, 5, 3, 15, 4, 0, {0, 0}};
    const zsh_wave swell = {1.1, 7, {-1, 0}};
    zsh_cell cells[15];
    size_t index[15];
    zsh_coast coast;
    if (zsh_build_coast(&tile, cells, 15, index, 15, &coast) != ZCONTRACT_OK)
        return 1;

    puts("x_m  distance_m  depth_m  speed_m/s  foam  wet_sand  transmission_rgb");
    for (int x = 0; x <= 16; x += 2) {
        zsh_sample s;
        if (zsh_eval_point(&coast, x, 4, 2.7, &swell, &s) != ZCONTRACT_OK)
            return 1;
        printf("%3d  %10.2f  %7.2f  %9.2f  %.2f  %8.2f  %.2f %.2f %.2f\n",
               x, s.coast.signed_dist_m, s.depth_m, s.phase_speed_m_s,
               s.foam_coverage, s.wet_sand_factor, s.transmittance_rgb[0],
               s.transmittance_rgb[1], s.transmittance_rgb[2]);
    }
    return 0;
}
