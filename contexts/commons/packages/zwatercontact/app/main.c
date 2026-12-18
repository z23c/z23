/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include <stdio.h>
#include <zwatercontact/zwatercontact.h>

static bool calm(double x, double z, double time, zwc_surface *sample, void *ctx)
{
    (void)x;
    (void)z;
    (void)time;
    (void)ctx;
    *sample = (zwc_surface){.normal = {0, 1, 0}};
    return true;
}

int main(void)
{
    const zwc_station stations[] = {
        {{-0.7, -0.45, -1.4}, 0.5, 0.65, 0.45, 0.5, 0.1},
        {{ 0.7, -0.45, -1.4}, 0.5, 0.65, 0.45, 0.5, 0.1},
        {{-0.7, -0.45,  1.4}, 0.5, 0.65, 0.45, 0.5, 0.1},
        {{ 0.7, -0.45,  1.4}, 0.5, 0.65, 0.45, 0.5, 0.1}
    };
    const zwc_hull hull = {stations, 4, 1200, {0, 0, 0}, {1800, 2200, 600}};
    const zwc_water water = {1000, 9.81, calm, NULL};
    zwc_body body = {.pos = {0, 0.9, 0}, .quat = {1, 0, 0, 0}};
    double previous[4] = {0}, scratch[4], peak_spray = 0;
    zwc_result result;
    const zwc_load unloaded = {0};
    const zwc_load thrust = {.force_n = {0, 0, -6500}, .torque_nm = {2600, 0, 0}};
    for (unsigned i = 0; i < 720; ++i) {
        const zwc_load *load = i < 90 ? &unloaded : &thrust;
        enum zcontract_err err = zwc_step(&hull, &water, &body, load, 1.0/120,
                                         previous, scratch, 4, &result);
        if (err != ZCONTRACT_OK) {
            fprintf(stderr, "Contact step %u failed (%d)\n", i, err);
            return 1;
        }
        if (result.wake.bow_spray_m_s > peak_spray)
            peak_spray = result.wake.bow_spray_m_s;
    }
    printf("Buoyancy %.1f N, planing %.1f N, forward speed %.2f m/s\n",
           result.buoyancy_n, result.planing_lift_n, -body.velocity.z);
    printf("Wake width %.2f m, Kelvin half-angle %.3f rad, peak bow spray %.2f m/s\n",
           result.wake.width_m, result.wake.half_angle_rad, peak_spray);
    return 0;
}
