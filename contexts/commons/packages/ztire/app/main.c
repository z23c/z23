/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "ztire/ztire.h"
#include <stdio.h>

int main(void)
{
    ztire_model model = ztire_default();
    ztire_state state = {0};
    ztire_input sample = {
        .alpha_rad = 0.09, .gamma_rad = -0.02, .load_n = 4000,
        .speed_m_s = 32, .dt_s = 0.1, .tread_c = 70, .pressure_kpa = 220
    };
    puts("kappa   wet    Fx(N)    Fy(N)    Mz(N m)   onset(m/s)");
    for (int j = 0; j < 3; ++j) {
        ztire_output o;
        if (!ztire_run(&model, &state, &sample, 1, &o, 1)) return 1;
        printf("%5.2f  %4.1f  %7.1f  %7.1f  %8.2f   %8.2f\n",
               sample.kappa, sample.wet_fraction, o.fx, o.fy, o.mz, o.hydro_m_s);
        sample.kappa = -0.2;
        sample.wet_fraction = j;
    }
    return 0;
}
