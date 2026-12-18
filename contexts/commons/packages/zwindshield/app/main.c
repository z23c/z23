/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zwindshield/zwindshield.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>

enum { APP_W = 32, APP_H = 16, APP_N = APP_W * APP_H };

int main(void)
{
    static zwnd_cell grid[APP_N];
    static uint8_t rgba[APP_N * 4];
    static zwnd_state ws;
    zwnd_input in;
    zwnd_metrics m_storm, m_clear;
    uint64_t digest = 0;

    if (zwnd_init(&ws, grid, APP_W, APP_H, APP_N, NULL) != ZCONTRACT_OK) return 1;
    if (zwnd_reset_glass(&ws, 0.05f, 0.40f, 0.0f, -9.0f) != ZCONTRACT_OK) return 1;

    memset(&in, 0, sizeof in);
    in.snowfall_rate = 0.75;
    in.ambient_temp_c = -10.0;
    in.humidity = 0.85;
    in.vehicle_speed_mps = 13.0;
    in.crosswind_mps = 5.0;
    in.cabin_temp_c = 20.0;
    in.wiper_mode = ZWND_WIPER_OFF;
    in.defrost_level = 0.0;

    for (int i = 0; i < 80; ++i)
        if (zwnd_step(&ws, &in, 0.05) != ZCONTRACT_OK) return 1;
    if (zwnd_get_metrics(&ws, &m_storm) != ZCONTRACT_OK) return 1;

    in.wiper_mode = ZWND_WIPER_HIGH;
    in.defrost_level = 1.0;
    for (int i = 0; i < 200; ++i)
        if (zwnd_step(&ws, &in, 0.05) != ZCONTRACT_OK) return 1;
    if (zwnd_get_metrics(&ws, &m_clear) != ZCONTRACT_OK) return 1;
    if (zwnd_export_rgba(&ws, rgba, sizeof rgba) != ZCONTRACT_OK) return 1;
    if (zwnd_digest(&ws, &digest) != ZCONTRACT_OK) return 1;

    static const uint64_t k_golden = UINT64_C(0xf8981dc1a14a5920);
    printf("storm_vis=%.3f clear_vis=%.3f mean_temp=%.2f rgba0=(%u,%u,%u,%u) digest=%016" PRIx64 "\n",
           m_storm.driver_visibility, m_clear.driver_visibility, m_clear.mean_temp_c,
           rgba[0], rgba[1], rgba[2], rgba[3], digest);
    return (digest == k_golden) ? 0 : 2;
}
