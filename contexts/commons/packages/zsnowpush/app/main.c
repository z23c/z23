/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zsnowpush/zsnowpush.h"

#include <inttypes.h>
#include <stdio.h>

static struct zsnf_cell g_cells[1080 * 20];

int main(void)
{
    struct zsnf_config fcfg = zsnf_default_config(1080, 20, 0.5);
    struct zsnf_field field = {0};
    if (zsnf_init(&fcfg, g_cells, 1080 * 20, &field) != ZCONTRACT_OK) return 1;
    if (zsnf_mark_road_band(&field, 20, 7, 1060, 13, ZSNF_CELL_ROAD) != ZCONTRACT_OK) return 2;
    if (zsnf_fill_uniform(&field, 0.22, 180.0, -4.0, 0.0) != ZCONTRACT_OK) return 3;

    struct zplw_config pcfg = zplw_default_config();
    struct zplw_state plow = {0};
    if (zplw_init(&pcfg, &plow) != ZCONTRACT_OK) return 4;
    plow.lift_m = 0.0;
    plow.angle_rad = 28.0 * 0.017453292519943295;

    struct zsnp_config scfg = zsnp_default_config();
    struct zsnp_solver solver = {0};
    if (zsnp_init(&scfg, &solver) != ZCONTRACT_OK) return 5;

    struct zplw_pose pose = {
        .vehicle_x_m = 4.0, .vehicle_y_m = 5.0, .forward_speed_m_s = 8.0
    };
    struct zplw_command cmd = {
        .mode = ZPLW_MODE_FLOAT, .target_angle_rad = 28.0 * 0.017453292519943295
    };
    struct zsnp_reaction last_rx = {0};
    for (int step = 0; step < 1300; ++step) {
        pose.vehicle_x_m += 0.4;
        if (zplw_step(&pcfg, &pose, &cmd, 0.05, &plow) != ZCONTRACT_OK) return 6;
        if (zsnp_step(&scfg, &plow, 8.0, 0.05, &field, &solver, &last_rx) != ZCONTRACT_OK)
            return 7;
        cmd.snow = zsnp_to_plow_resistance(&last_rx);
    }
    if (zsnp_flush_carry(&scfg, &plow, &field, &solver) != ZCONTRACT_OK) return 8;

    struct zsnf_stats stats = {0};
    if (zsnf_compute_stats(&field, &stats) != ZCONTRACT_OK) return 9;
    printf("zsnowpush 520m run: swept=%.1f kg cast=%.1f kg aval=%.1f kg "
           "exposed=%.1f%% max_bank=%.3f m drag=%.0f N mass_err=%.2e kg digest=0x%016" PRIx64 "\n",
           solver.total_swept_mass_kg, solver.total_cast_mass_kg,
           solver.total_avalanche_kg, stats.exposed_road_fraction * 100.0,
           stats.max_depth_m, last_rx.drag_n, zsnf_conservation_error_kg(&field),
           zsnp_digest(&solver));
    return 0;
}
