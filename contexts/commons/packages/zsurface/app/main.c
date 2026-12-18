/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zsurface/zsurface.h"

#include <stdio.h>

int main(void)
{
    zsrf_registry registry;
    zsrf_props asphalt, wet, snowy, ice;
    zsrf_pair contact;
    if (zsrf_registry_init(&registry) != ZCONTRACT_OK ||
        zsrf_lookup(&registry, ZSRF_ASPHALT, &asphalt) != ZCONTRACT_OK ||
        zsrf_lookup(&registry, ZSRF_ICE, &ice) != ZCONTRACT_OK ||
        zsrf_eval_env(&asphalt, 1, 0, 0, 12, &wet) != ZCONTRACT_OK ||
        zsrf_eval_env(&asphalt, 0, .25, 0, -10, &snowy) != ZCONTRACT_OK ||
        zsrf_contact_pair(&asphalt, &ice, &contact) != ZCONTRACT_OK) {
        fputs("Surface query failed.\n", stderr);
        return 1;
    }

    printf("Asphalt static friction %.3f dry, %.3f wet\n",
           asphalt.mu_static, wet.mu_static);
    printf("Wet albedo reduction %.0f%%\n", 100.0 * wet.wet_darkening);
    printf("Snow cover rolling resistance %.3f and high-band absorption %.3f\n",
           snowy.c_rr, snowy.absorption[ZSRF_HIGH]);
    printf("Asphalt and ice contact %.3f static friction, %.3f kinetic friction\n",
           contact.mu_static, contact.mu_kinetic);
    return 0;
}
