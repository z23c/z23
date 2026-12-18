/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zplow/zplow.h"

#include <inttypes.h>
#include <stdio.h>

int main(void)
{
    struct zplw_config cfg = zplw_default_config();
    struct zplw_state st = {0};
    if (zplw_init(&cfg, &st) != ZCONTRACT_OK) return 1;

    struct zplw_pose pose = {
        .vehicle_x_m = 0.0, .vehicle_y_m = 0.0, .vehicle_z_m = 0.0,
        .heading_rad = 0.0, .forward_speed_m_s = 7.5
    };
    struct zplw_command cmd = {
        .mode = ZPLW_MODE_DOWN_PRESSURE,
        .target_angle_rad = 28.0 * 0.017453292519943295,
        .downforce_frac = 0.4,
        .snow = { .drag_n = 7200.0, .side_n = 1900.0, .lift_n = 350.0, .cop_offset_m = 0.15 }
    };

    for (int i = 0; i < 120; ++i) {
        pose.vehicle_x_m += pose.forward_speed_m_s * 0.02;
        cmd.obstacle_force_n = (i >= 80 && i < 84) ? 45000.0 : 0.0;
        if (zplw_step(&cfg, &pose, &cmd, 0.02, &st) != ZCONTRACT_OK) return 2;
    }

    printf("zplow: lift=%.3f m angle=%.1f deg HydL=%.3f m HydR=%.3f m "
           "Fx=%.0f N Yaw=%.0f Nm area=%.3f m2 digest=0x%016" PRIx64 "\n",
           st.lift_m, st.angle_rad / 0.017453292519943295,
           st.hydraulic_l_m, st.hydraulic_r_m,
           st.wrench.fx_n, st.wrench.yaw_nm,
           st.footprint.swept_area_m2, zplw_digest(&st));
    return 0;
}
