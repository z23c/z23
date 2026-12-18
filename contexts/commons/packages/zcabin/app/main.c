/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zcabin/zcabin.h"

#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

int main(void)
{
    static zcab_state cab;
    zcab_input in;
    zcab_gauges g;
    zcab_pose cam;
    zcab_mirror_frustum left_m;
    uint64_t digest = 0;

    if (zcab_init(&cab, NULL) != ZCONTRACT_OK) return 1;
    if (zcab_set_switch(&cab, ZCAB_SW_HEADLIGHTS, true) != ZCONTRACT_OK) return 1;
    if (zcab_set_switch(&cab, ZCAB_SW_AMBER_BEACON, true) != ZCONTRACT_OK) return 1;
    if (zcab_set_switch(&cab, ZCAB_SW_PLOW_LIGHTS, true) != ZCONTRACT_OK) return 1;
    if (zcab_set_wiper_mode(&cab, ZCAB_WIPER_LOW) != ZCONTRACT_OK) return 1;
    if (zcab_set_defrost_level(&cab, 0.80) != ZCONTRACT_OK) return 1;

    memset(&in, 0, sizeof in);
    in.speed_mps = 12.5;
    in.engine_rpm = 1820.0;
    in.hydraulic_demand = 0.55;
    in.blade_height_m = 0.03;
    in.blade_angle_rad = 0.38;
    in.blade_float = 1;
    in.head_yaw_rad = -0.10;
    in.head_pitch_rad = -0.04;

    for (int i = 0; i < 120; ++i) {
        in.steer_norm = 0.30 * sin((double)i * 0.07);
        in.road_bump_m = 0.05 * cos((double)i * 0.20);
        in.accel_long_mps2 = -1.2 * sin((double)i * 0.05);
        in.accel_lat_mps2 = 1.6 * sin((double)i * 0.07);
        in.plow_impact = (i == 40) ? 0.5 : 0.0;
        in.salt_kg = 4200.0 - (double)i * 3.0;
        if (zcab_step(&cab, &in, 1.0 / 60.0) != ZCONTRACT_OK) return 1;
    }

    if (zcab_read_gauges(&cab, &g) != ZCONTRACT_OK) return 1;
    if (zcab_sample_node_pose(&cab, ZCAB_NODE_CAMERA_CABIN, 1.0, &cam) != ZCONTRACT_OK) return 1;
    if (zcab_compute_mirror_frustum(&cab, ZCAB_MIRROR_LEFT, 1.0, &left_m) != ZCONTRACT_OK) return 1;
    if (zcab_digest(&cab, &digest) != ZCONTRACT_OK) return 1;

    static const uint64_t k_golden = UINT64_C(0x5dfe7ef845b1df19);
    printf("speed_mph=%.2f rpm=%.0f hyd_psi=%.0f cam_y=%.3f left_mirror_fz=%.3f digest=%016" PRIx64 "\n",
           g.speed_mph, g.tach_rpm, g.hydraulic_psi, cam.pos.y, left_m.forward.z, digest);
    return (digest == k_golden) ? 0 : 2;
}
