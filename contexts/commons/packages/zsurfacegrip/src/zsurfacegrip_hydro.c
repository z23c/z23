/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zsurfacegrip_internal.h"

#include "ztire/ztire.h"

#include <math.h>

/* Standing water lifts the patch as speed approaches the tread-adjusted
 * onset. Deeper water and a worn tread move that onset down. A heavier
 * load raises contact pressure and delays the lift. Dry pavement stays at 0.
 */
double zsg_hydro_ratio(double water_mm, double speed, double tread, double load_n)
{
    double kpa, v_ref, v_h, depth, s2, h;

    if (water_mm <= 0.0 || speed <= 0.0)
        return 0.0;
    kpa = load_n / 24.0;
    if (kpa < 1.0)
        kpa = 1.0;
    v_ref = ztire_default().hydro_coefficient * sqrt(kpa);
    v_h = v_ref * (0.62 + 0.78 * tread) / (1.0 + 0.055 * water_mm);
    depth = 1.0 - exp(-water_mm / 4.0);
    s2 = speed * speed;
    h = depth * s2 / (s2 + v_h * v_h);
    if (h < 0.0)
        h = 0.0;
    if (h > 1.0)
        h = 1.0;
    return h;
}
