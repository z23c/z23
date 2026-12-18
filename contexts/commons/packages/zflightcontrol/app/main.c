/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zflightcontrol/zflightcontrol.h"

#include <stdio.h>

int main(void)
{
    const double degree = 3.14159265358979323846 / 180.0;
    struct zair_params aircraft;
    struct zfc_config config;
    if (!zair_default_trainer(&aircraft) ||
        zfc_config_from_aircraft(&aircraft, ZFC_CIVIL, &config) != ZCONTRACT_OK) {
        fputs("Could not initialize the flight model.\n", stderr);
        return 1;
    }

    const struct zfc_sample sample = {
        .airspeed_mps = 40, .density_kgm3 = 1.225, .load_g = 1,
        .heading_rad = 355 * degree, .altitude_m = 1200
    };
    const struct zfc_command command = {
        .mode = ZFC_MODE_NORMAL_FBW, .holds = ZFC_HDG_HOLD | ZFC_ALT_HOLD | ZFC_SPEED_HOLD,
        .target_heading_rad = 10 * degree, .target_altitude_m = 1500,
        .target_speed_mps = 45, .throttle = 0.5
    };
    struct zfc_state state = {0};
    struct zfc_output out;
    if (zfc_step(&config, &state, &sample, &command, 0.1, &out) != ZCONTRACT_OK) {
        fputs("The flight controller rejected the sample.\n", stderr);
        return 1;
    }
    printf("Bank target %.1f deg, climb target %.1f m/s, pitch target %.1f deg\n",
           out.guidance.bank_target_rad / degree, out.guidance.vertical_speed_target_mps,
           out.guidance.pitch_target_rad / degree);
    printf("Throttle %.3f, roll %.1f N m, pitch %.1f N m, yaw %.1f N m\n",
           out.guidance.throttle, out.roll_nm, out.pitch_nm, out.yaw_nm);
    return 0;
}
