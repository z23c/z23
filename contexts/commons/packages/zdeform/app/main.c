/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zdeform/zdeform.h"
#include <math.h>
#include <stdio.h>

static double volume(const struct zdef_particle p[4]) {
    double a[3], b[3], c[3];
    for (unsigned k = 0; k < 3; ++k) {
        a[k] = p[1].pos[k] - p[0].pos[k];
        b[k] = p[2].pos[k] - p[0].pos[k];
        c[k] = p[3].pos[k] - p[0].pos[k];
    }
    return (a[0]*(b[1]*c[2] - b[2]*c[1]) + a[1]*(b[2]*c[0] - b[0]*c[2])
            + a[2]*(b[0]*c[1] - b[1]*c[0])) / 6;
}

static bool drop(void) {
    struct zdef_world w;
    struct zdef_particle p[4] = {
        {.pos={0,1,0}, .inv_mass=1}, {.pos={1,1,0}, .inv_mass=1},
        {.pos={0,2,0}, .inv_mass=1}, {.pos={0,1,1}, .inv_mass=1}
    };
    struct zdef_constraint c[7];
    if (!zdef_init(&w, p, 4, c, 7) || !zdef_set_ground(&w, 0, 0.5))
        return false;
    for (size_t i = 1; i < 4; ++i)
        for (size_t j = 0; j < i; ++j)
            if (!zdef_add_distance(&w, i, j, j ? sqrt(2) : 1, 1e-5, 0))
                return false;
    if (!zdef_add_tet_volume(&w, 0, 1, 2, 3, 0)) return false;
    double peak = 0;
    puts("frame   apex (m)   volume (m^3)");
    for (unsigned frame = 1; frame <= 120; ++frame) {
        if (!zdef_step(&w, 1.0/60, 8)) return false;
        double v = volume(p);
        if (!isfinite(v)) return false;
        peak = fmax(peak, fabs(6*v - 1));
        if (frame%15 == 0)
            printf("%5u   %8.5f   %.8f\n", frame, p[2].pos[1], v);
    }
    printf("Peak relative volume error %.6f%%\n", peak*100);
    return peak < 0.02;
}

int main(void) {
    if (drop()) return 0;
    fputs("Tetrahedron drop failed\n", stderr);
    return 1;
}
