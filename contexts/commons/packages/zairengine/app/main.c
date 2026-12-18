/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zairengine/zairengine.h"

#include <stdio.h>

int main(void)
{
    const enum zae_kind kinds[] = {ZAE_PISTON_PROP, ZAE_TURBOFAN, ZAE_AFTERBURNER_JET, ZAE_TURBOPROP};
    const char *const names[] = {"Piston propeller", "Turbofan", "Reheat jet", "Turboprop"};
    const double altitudes[2] = {0.0, 6000.0};
    puts("Engine             Height (m)   Thrust (N)   Torque (N m)   Fuel (kg/s)   EGT (C)");
    for (size_t i = 0; i < sizeof kinds / sizeof kinds[0]; ++i) {
        struct zae_params p;
        struct zae_state s;
        struct zae_output out;
        struct zae_input in = {.airspeed_mps = 45, .throttle = 1, .mixture = 1,
                               .afterburner = kinds[i] == ZAE_AFTERBURNER_JET};
        if (zae_defaults(kinds[i], &p) != ZCONTRACT_OK
            || zae_init(&p, 200, &s) != ZCONTRACT_OK)
            return 1;
        for (size_t j = 0; j < sizeof altitudes / sizeof altitudes[0]; ++j) {
            in.altitude_m = altitudes[j];
            for (unsigned frame = 0; frame < 80; ++frame)
                if (zae_step(&s, &in, 0.25, &out) != ZCONTRACT_OK) return 1;
            printf("%-17s %10.0f %12.1f %14.2f %13.5f %9.1f\n", names[i], in.altitude_m,
                   out.thrust_n, out.torque_nm, out.fuel_flow_kg_s, out.egt_c);
        }
    }
    return 0;
}
