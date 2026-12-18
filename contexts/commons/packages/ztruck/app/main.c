/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "ztruck/ztruck.h"

#include <inttypes.h>
#include <math.h>
#include <stdio.h>

int main(void)
{
    struct ztrk_config cfg = ztrk_default_snowplow();
    struct ztrk_state st = {0};
    if (ztrk_init(&cfg, 6800.0, &st) != ZCONTRACT_OK) return 1;

    struct ztrk_input in = {0};
    in.gear = 2;
    in.throttle = 0.85;
    in.drive_mode = ZTRK_DRIVE_6X6;
    in.diff_mode = ZD_LOCKED;
    in.grade_rad = atan(0.05);
    in.plow.fx_n = -9500.0;
    in.plow.fy_n = 2800.0;
    for (uint32_t i = 0; i < ZTRK_MAX_WHEELS; ++i) {
        in.wheels[i].surface = ZSG_PACKED_SNOW;
        in.wheels[i].weather = (struct zsg_weather){
            .wetness = 0.1, .snow_cover = 0.8, .ambient_c = -5.0
        };
    }

    struct ztrk_step_diag diag = {0};
    for (int step = 0; step < 250; ++step) {
        in.gear = (st.vx_m_s < 3.0) ? 1 : 2;
        if (ztrk_step(&cfg, &in, 0.02, &st, &diag) != ZCONTRACT_OK) return 2;
    }

    printf("ztruck 6x6 snowplow: mass=%.0f kg v=%.2f m/s dist=%.1f m elev=%.2f m "
           "rpm=%.0f Fz=%.0f N digest=0x%016" PRIx64 "\n",
           st.inertia.total_mass_kg, st.vx_m_s, st.distance_m, st.z_m,
           diag.engine_rpm, diag.total_normal_n, ztrk_digest(&st));
    return 0;
}
