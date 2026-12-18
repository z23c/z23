/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: zmotor demonstration and end-to-end selftest. */

#include "zmotor/zmotor.h"

#include <stdio.h>
#include <string.h>

static int selftest(void)
{
    struct zmot_params params;
    struct zmot_state state;
    struct zmot_state initial;
    struct zmot_energy_audit audit;
    int index;
    memset(&params, 0, sizeof params);
    params.model = ZMOT_DC_BRUSHED;
    params.R_ohm = 0.8;
    params.L_h = 0.02;
    params.kt_nm_per_a = 0.05;
    params.ke_v_per_rad_s = 0.05;
    params.inertia_kg_m2 = 0.002;
    params.viscous_b_nm_s = 0.0001;
    params.coulomb_nm = 0.001;
    params.max_current_a = 20.0;
    params.max_voltage_v = 24.0;
    params.thermal_cap_j_per_k = 150.0;
    params.thermal_res_k_per_w = 2.5;
    params.ambient_k = 293.15;
    params.tempco_copper_per_k = 0.00393;
    params.max_winding_k = 400.0;
    if (!zmot_init(&params, &state))
        return 1;
    initial = state;
    for (index = 0; index < 1200; index++) {
        if (!zmot_step(&params, &state, 24.0, 0.05, 0.005))
            return 1;
    }
    if (!zmot_energy_audit(&params, &initial, &state, &audit) || !audit.balanced)
        return 1;
    printf("i_a=%.9f omega_rad_s=%.9f winding_k=%.9f energy_error=%.3g\n",
           state.current_a, state.omega_rad_s, state.winding_k,
           audit.relative_error);
    printf("digest=%016llx\n", (unsigned long long)zmot_digest(&state));
    printf("zmotor selftest ok\n");
    return 0;
}

int main(int argc, char **argv)
{
    if (argc == 1)
        return selftest();
    if (argc == 2 && strcmp(argv[1], "selftest") == 0)
        return selftest();
    fprintf(stderr, "usage: zmotor [selftest]\n");
    return 2;
}
