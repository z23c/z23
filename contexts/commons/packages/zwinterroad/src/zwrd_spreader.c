/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zwrd_internal.h"

static bool zwrd_spreader_valid(const struct zwrd_spreader_cmd *cmd)
{
    if (!cmd) return false;
    if (!isfinite(cmd->world_x) || !isfinite(cmd->world_z) || !isfinite(cmd->heading_rad)) {
        return false;
    }
    if (!zwrd_finite_range(cmd->speed_mps, 0.0, 45.0)) return false;
    if (!zwrd_finite_range(cmd->flow_rate_g_s, 0.0, 5000.0)) return false;
    if (!zwrd_finite_range(cmd->spread_width_m, 1.0, 20.0)) return false;
    if (!zwrd_finite_range(cmd->fan_angle_deg, 20.0, 180.0)) return false;
    if (!zwrd_finite_range(cmd->spinner_rpm, 0.0, 2000.0)) return false;
    if (!zwrd_finite_range(cmd->dt_s, 0.0, 60.0)) return false;
    return true;
}

static double zwrd_fan_weight(double local_rear, double local_lat,
                              double throw_reach, double half_width,
                              double half_fan_rad)
{
    if (local_rear < 0.0 || local_rear > throw_reach) return 0.0;
    if (fabs(local_lat) > half_width) return 0.0;
    double angle = atan2(fabs(local_lat), local_rear + 0.35);
    if (angle > half_fan_rad) return 0.0;
    double lat_norm = fabs(local_lat) / half_width;
    double rear_norm = local_rear / throw_reach;
    /* Cosine-weighted spinner distribution: denser near center, feathered edges. */
    double w_lat = 0.35 + 0.65 * cos(0.5 * ZWRD_PI * lat_norm);
    double w_rear = sin(ZWRD_PI * zwrd_clamp(rear_norm, 0.05, 0.95));
    return w_lat * (0.4 + 0.6 * w_rear);
}

enum zcontract_err zwrd_grid_apply_spreader(struct zwrd_grid *grid,
                                            const struct zwrd_spreader_cmd *cmd,
                                            double *out_total_salt_g)
{
    if (!zwrd_grid_valid(grid) || !zwrd_spreader_valid(cmd)) {
        return ZCONTRACT_INVALID_ARG;
    }
    double total_salt = cmd->flow_rate_g_s * cmd->dt_s;
    if (total_salt <= 0.0 || cmd->spinner_rpm <= 1.0) {
        if (out_total_salt_g) *out_total_salt_g = 0.0;
        return ZCONTRACT_OK;
    }

    double spinner_gain = zwrd_clamp(cmd->spinner_rpm / 450.0, 0.4, 1.8);
    double half_width = 0.5 * cmd->spread_width_m * spinner_gain;
    double throw_reach = zwrd_clamp(2.2 * spinner_gain + cmd->speed_mps * cmd->dt_s, 1.5, 16.0);
    double half_fan_rad = 0.5 * cmd->fan_angle_deg * (ZWRD_PI / 180.0);
    double s = sin(cmd->heading_rad);
    double c = cos(cmd->heading_rad);
    double cell_area = grid->cell_size_m * grid->cell_size_m;

    double weights[ZWRD_MAX_CELLS];
    double weight_sum = 0.0;
    uint32_t total_cells = grid->width * grid->height;

    for (uint32_t gy = 0; gy < grid->height; ++gy) {
        for (uint32_t gx = 0; gx < grid->width; ++gx) {
            uint32_t idx = gy * grid->width + gx;
            double cx = grid->origin_x + ((double)gx + 0.5) * grid->cell_size_m;
            double cz = grid->origin_z + ((double)gy + 0.5) * grid->cell_size_m;
            double dx = cx - cmd->world_x;
            double dz = cz - cmd->world_z;
            /* Forward is (sin, -cos), so rear is (-sin, cos); right is (cos, sin). */
            double local_rear = -dx * s + dz * c;
            double local_lat = dx * c + dz * s;
            double w = zwrd_fan_weight(local_rear, local_lat, throw_reach, half_width, half_fan_rad);
            weights[idx] = w;
            weight_sum += w;
        }
    }

    double deposited = 0.0;
    if (weight_sum > 1e-12) {
        for (uint32_t i = 0; i < total_cells; ++i) {
            if (weights[i] > 0.0 && !zwrd_cell_valid(&grid->cells[i])) {
                return ZCONTRACT_INVALID_ARG;
            }
        }
        for (uint32_t i = 0; i < total_cells; ++i) {
            if (weights[i] <= 0.0) continue;
            double salt_g = total_salt * (weights[i] / weight_sum);
            double add_g_m2 = salt_g / cell_area;
            grid->cells[i].salt_g_m2 = zwrd_clamp(grid->cells[i].salt_g_m2 + add_g_m2, 0.0, 2000.0);
            deposited += salt_g;
        }
    }
    if (out_total_salt_g) *out_total_salt_g = deposited;
    return ZCONTRACT_OK;
}

static bool zwrd_cell_in_plow_box(const struct zwrd_grid *grid,
                                  uint32_t gx, uint32_t gy,
                                  double world_x, double world_z,
                                  double s, double c,
                                  double hl, double hw)
{
    double cx = grid->origin_x + ((double)gx + 0.5) * grid->cell_size_m;
    double cz = grid->origin_z + ((double)gy + 0.5) * grid->cell_size_m;
    double dx = cx - world_x;
    double dz = cz - world_z;
    double lf = dx * s - dz * c;
    double ll = dx * c + dz * s;
    return fabs(lf) <= hl && fabs(ll) <= hw;
}

static bool zwrd_plow_touched_cells_valid(const struct zwrd_grid *grid,
                                          double world_x, double world_z,
                                          double s, double c,
                                          double hl, double hw)
{
    for (uint32_t gy = 0; gy < grid->height; ++gy) {
        for (uint32_t gx = 0; gx < grid->width; ++gx) {
            if (!zwrd_cell_in_plow_box(grid, gx, gy, world_x, world_z, s, c, hl, hw)) {
                continue;
            }
            if (!zwrd_cell_valid(&grid->cells[gy * grid->width + gx])) return false;
        }
    }
    return true;
}

enum zcontract_err zwrd_grid_plow_clear(struct zwrd_grid *grid,
                                        double world_x, double world_z,
                                        double heading_rad,
                                        double blade_width_m,
                                        double length_m,
                                        double clear_efficiency,
                                        double *out_cleared_kg)
{
    if (!zwrd_grid_valid(grid) || !isfinite(world_x) || !isfinite(world_z) ||
        !isfinite(heading_rad) || !zwrd_finite_range(blade_width_m, 0.5, 12.0) ||
        !zwrd_finite_range(length_m, 0.2, 30.0) ||
        !zwrd_finite_range(clear_efficiency, 0.0, 1.0)) {
        return ZCONTRACT_INVALID_ARG;
    }
    double s = sin(heading_rad);
    double c = cos(heading_rad);
    double hw = 0.5 * blade_width_m;
    double hl = 0.5 * length_m;
    if (!zwrd_plow_touched_cells_valid(grid, world_x, world_z, s, c, hl, hw)) {
        return ZCONTRACT_INVALID_ARG;
    }

    double cell_area = grid->cell_size_m * grid->cell_size_m;
    double cleared = 0.0;
    for (uint32_t gy = 0; gy < grid->height; ++gy) {
        for (uint32_t gx = 0; gx < grid->width; ++gx) {
            if (!zwrd_cell_in_plow_box(grid, gx, gy, world_x, world_z, s, c, hl, hw)) {
                continue;
            }
            struct zwrd_cell *cell = &grid->cells[gy * grid->width + gx];
            double rm_snow = cell->snow_kg_m2 * clear_efficiency;
            double rm_slush = cell->slush_kg_m2 * (0.85 * clear_efficiency);
            cell->snow_kg_m2 -= rm_snow;
            cell->slush_kg_m2 -= rm_slush;
            cleared += (rm_snow + rm_slush) * cell_area;
        }
    }
    if (out_cleared_kg) *out_cleared_kg = cleared;
    return ZCONTRACT_OK;
}
