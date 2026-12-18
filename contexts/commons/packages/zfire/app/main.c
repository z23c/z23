/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zfire/zfire.h"
#include <stdio.h>

int main(void)
{
    enum { width = 15, count = width * 24, seed = 3 * width + width / 2 };
    zfire_cell cells[2][count];
    zfire_grid g = zfire_defaults(width, 24, 1);
    for (int i = 0; i < count; ++i)
        cells[0][i] = (zfire_cell){.temperature = g.ambient, .oxygen = 0.21};
    cells[0][seed] = (zfire_cell){.temperature = 1300, .fuel = 0.05, .oxygen = 0.2};
    for (int i = 0; i < 80; ++i) {
        zfire_cell *next = cells[(i + 1) % 2];
        if (!zfire_step(g, 0.002, cells[i % 2], count, next, count))
            return 1;
        if (i % 10 == 9) {
            zfire_cell c = next[seed];
            zfire_rgb rgb;
            if (!zfire_emission(c.temperature, 5000 * c.soot * g.spacing, &rgb))
                return 1;
            printf("%.3f s  %.1f K  %.3f m/s  RGB %.6g %.6g %.6g\n",
                   (i + 1) * 0.002, c.temperature, c.velocity[1],
                   rgb.red, rgb.green, rgb.blue);
        }
    }
    return 0;
}
