/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zvehiclewear/zvehiclewear.h"

#include <stdio.h>

int main(void)
{
    struct zvw_vehicle vehicle;
    struct zvw_input in;
    struct zvw_factors factors;
    uint8_t blob[ZVW_BLOB_MAX];
    size_t n = 0;
    int i;
    if (!zvw_init(&vehicle))
        return 1;
    in.dt_s = 0.1;
    in.ambient_c = 20.0;
    in.throttle = 0.30;
    in.rpm = 2500.0;
    in.redline_rpm = 7000.0;
    in.coolant_c = 90.0;
    in.clutch_slip = 0.0;
    in.surface = ZVW_ASPHALT;
    for (i = 0; i < ZVW_WHEELS; ++i) {
        in.wheel[i].slip_ratio = 0.05;
        in.wheel[i].slip_angle_rad = 0.01;
        in.wheel[i].load_n = 3500.0;
        in.wheel[i].speed_m_s = 20.0;
        in.wheel[i].brake = 0.10;
        in.wheel[i].jounce = 0.05;
    }
    if (!zvw_step(&vehicle, &in, &factors))
        return 1;
    if (!zvw_encode(&vehicle, blob, sizeof blob, &n))
        return 1;
    printf("%zu\n", n);
    return factors.grip[0] > 0.0 ? 0 : 1;
}
