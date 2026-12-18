/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zsnowfield/zsnowfield.h"

#include <inttypes.h>
#include <stdio.h>

static struct zsnf_cell g_cells[64 * 24];
static uint8_t g_buf[32768];

int main(void)
{
    struct zsnf_config cfg = zsnf_default_config(64, 24, 0.5);
    struct zsnf_field field = {0};
    if (zsnf_init(&cfg, g_cells, 64 * 24, &field) != ZCONTRACT_OK) return 1;
    if (zsnf_mark_road_band(&field, 0, 6, 64, 18, ZSNF_CELL_ROAD) != ZCONTRACT_OK) return 2;
    if (zsnf_fill_uniform(&field, 0.16, 175.0, -4.5, 0.0) != ZCONTRACT_OK) return 3;

    zwx_conditions wx = { .cloud_cover = 1.0, .snow_rate_mm_h = 18.0, .barometric_hpa = 1009.0 };
    zsc_environment env = {
        .surface_normal = { 0.0, 1.0, 0.0 },
        .wind_mps = { 4.0, 0.0, 0.0 },
        .temp_c = -4.0, .solar_w_m2 = 15.0, .shelter = 0.0
    };
    if (zsnf_step_weather(&field, &wx, &env, 1200.0) != ZCONTRACT_OK) return 4;

    size_t wire_len = 0;
    if (zsnf_serialize(&field, g_buf, sizeof(g_buf), &wire_len) != ZCONTRACT_OK) return 5;

    struct zsnf_stats st = {0};
    if (zsnf_compute_stats(&field, &st) != ZCONTRACT_OK) return 6;
    printf("zsnowfield: mass=%.2f kg err=%.2e kg mean_d=%.3f m wire=%zu B digest=0x%016" PRIx64 "\n",
           st.total_mass_kg, zsnf_conservation_error_kg(&field),
           st.mean_depth_m, wire_len, zsnf_digest(&field));
    return 0;
}
