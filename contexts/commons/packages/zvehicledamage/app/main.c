/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zvehicledamage/zvehicledamage.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>

int main(void)
{
    struct zvd_vehicle car;
    struct zvd_impact hit;
    double energy = 0;
    if (zvd_stock(&car) != ZVD_OK)
        return 1;
    memset(&hit, 0, sizeof hit);
    hit.point = (struct zvd_vec3){2.31, 0, 0.52};
    hit.normal = (struct zvd_vec3){-1, 0, 0};
    hit.v_rel = 22;
    hit.impact_mass_kg = 500000;
    if (zvd_apply_impact(&car, &hit, &energy) != ZVD_OK)
        return 1;
    printf("%016" PRIx64 "\n", zvd_digest(&car));
    return energy > 0 ? 0 : 1;
}
