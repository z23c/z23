/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zchem/zchem.h"
#include <inttypes.h>
#include <stdio.h>

int main(void)
{
    const zchem_term haber[] = {
        {"N2", 1, 2, false}, {"H2", 3, 3, false}, {"NH3", 2, 0, true}
    };
    zchem_solution s;
    zchem_formula water, lime, sulfate;
    zchem_gas ideal, real;
    zchem_batch batch;
    double rate, ph;
    if (!zchem_molar_mass("H2O", &water) || !zchem_molar_mass("Ca(OH)2", &lime) ||
        !zchem_molar_mass("Fe2(SO4)3", &sulfate) || !zchem_stoich_solve(haber, 3, &s) ||
        !zchem_ideal_gas(1, 0.5, 350, &ideal) ||
        !zchem_vdw_pressure("CO2", 1, 0.5, 350, &real) ||
        !zchem_arrhenius_k(1e9, 50000, 350, &rate) ||
        !zchem_reactor_step((zchem_batch){1,0,0}, 2, 1, 0, 20, &batch) ||
        !zchem_buffer_ph(ZCHEM_BUFFER, 4.756, 0.1, 0.1, &ph)) {
        fputs("zchem demonstration calculation failed\n", stderr);
        return 1;
    }
    char report[512];
    int n = snprintf(report, sizeof report,
        "H2O %.3f, Ca(OH)2 %.3f, Fe2(SO4)3 %.3f g/mol\n"
        "Limiting %s, extent %.6f mol, NH3 %.6f g, total %.6f -> %.6f g\n"
        "CO2 ideal %.6f bar, real %.6f bar, Z %.6f\n"
        "k %.6f /s, equilibrium B/A %.6f, buffer pH %.6f\n",
        water.grams_per_mol, lime.grams_per_mol, sulfate.grams_per_mol,
        haber[s.limiting].formula, s.extent, s.grams[2], s.mass_in, s.mass_out,
        ideal.pressure_bar, real.pressure_bar, real.z, rate, batch.b / batch.a, ph);
    if (n < 0 || (size_t)n >= sizeof report) return 1;
    uint64_t hash = UINT64_C(14695981039346656037);
    for (int i = 0; i < n; ++i)
        hash = (hash ^ (unsigned char)report[i]) * UINT64_C(1099511628211);
    return printf("%sFNV-1a-64 %016" PRIx64 "\n", report, hash) < 0;
}
