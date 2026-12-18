/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZWINTERROAD_H
#define ZWINTERROAD_H

#include "zcontract/zcontract.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Caller-owned winter road surface treatment and thermodynamics.
 * Models Salt_Spreader fan distribution, NaCl eutectic freezing-point
 * depression, snow-to-slush melting, crossfall water drainage, black-ice
 * refreezing, and coupled physics/wet-asphalt reflection shader parameters. */

enum {
    ZWRD_MAX_GRID_W = 32,
    ZWRD_MAX_GRID_H = 32,
    ZWRD_MAX_CELLS = 1024
};

enum zwrd_surface_class {
    ZWRD_SURF_DRY_ASPHALT = 0,
    ZWRD_SURF_WET_ASPHALT = 1,
    ZWRD_SURF_SLUSH = 2,
    ZWRD_SURF_PACKED_SNOW = 3,
    ZWRD_SURF_BLACK_ICE = 4,
    ZWRD_SURF_COUNT = 5
};

struct zwrd_cell {
    double snow_kg_m2;
    double slush_kg_m2;
    double water_kg_m2;
    double black_ice_kg_m2;
    double salt_g_m2;
    double surface_temp_c;
    double drainage_rate_s;
};

struct zwrd_env {
    double air_temp_c;
    double road_subbase_temp_c;
    double snowfall_rate_kg_m2_s;
    double solar_w_m2;
    double wind_mps;
    double traffic_heat_w_m2;
};

/* Parameters for the rear Salt_Spreader fan attachment. */
struct zwrd_spreader_cmd {
    double world_x;
    double world_z;
    double heading_rad;
    double speed_mps;
    double flow_rate_g_s;
    double spread_width_m;
    double fan_angle_deg;
    double spinner_rpm;
    double dt_s;
};

/* Coupled output for vehicle physics (zsurfacegrip) and wet-asphalt shaders. */
struct zwrd_surface_params {
    enum zwrd_surface_class dominant_class;
    double mu_peak;
    double mu_slide;
    double rolling_resistance_crr;
    double wetness;
    double snow_cover;
    double water_depth_mm;
    double black_ice_fraction;
    double slush_fraction;
    double brine_mass_frac;
    double freeze_point_c;
    float albedo[3];
    float roughness;
    float specularity;
    float puddle_reflectivity;
    float salt_frost_mask;
};

struct zwrd_grid {
    uint32_t width;
    uint32_t height;
    double origin_x;
    double origin_z;
    double cell_size_m;
    double sim_time_s;
    struct zwrd_cell cells[ZWRD_MAX_CELLS];
};

/* NaCl-H2O eutectic curve: 0% -> 0.0 C down to 23.3% -> -21.1 C. */
enum zcontract_err zwrd_nacl_freezing_point_c(double brine_mass_frac,
                                              double *out_temp_c);

enum zcontract_err zwrd_cell_init(struct zwrd_cell *cell,
                                  double surface_temp_c,
                                  double snow_kg_m2,
                                  double drainage_rate_s);

enum zcontract_err zwrd_cell_brine_fraction(const struct zwrd_cell *cell,
                                            double *out_frac);

enum zcontract_err zwrd_cell_step(struct zwrd_cell *cell,
                                  const struct zwrd_env *env,
                                  double dt_s);

enum zcontract_err zwrd_cell_eval_surface(const struct zwrd_cell *cell,
                                          struct zwrd_surface_params *out);

enum zcontract_err zwrd_grid_init(struct zwrd_grid *grid,
                                  uint32_t width, uint32_t height,
                                  double origin_x, double origin_z,
                                  double cell_size_m,
                                  double init_temp_c,
                                  double init_snow_kg_m2);

enum zcontract_err zwrd_grid_apply_spreader(struct zwrd_grid *grid,
                                            const struct zwrd_spreader_cmd *cmd,
                                            double *out_total_salt_g);

enum zcontract_err zwrd_grid_plow_clear(struct zwrd_grid *grid,
                                        double world_x, double world_z,
                                        double heading_rad,
                                        double blade_width_m,
                                        double length_m,
                                        double clear_efficiency,
                                        double *out_cleared_kg);

enum zcontract_err zwrd_grid_step(struct zwrd_grid *grid,
                                  const struct zwrd_env *env,
                                  double dt_s);

enum zcontract_err zwrd_grid_sample(const struct zwrd_grid *grid,
                                    double world_x, double world_z,
                                    struct zwrd_surface_params *out);

enum zcontract_err zwrd_grid_digest(const struct zwrd_grid *grid,
                                    uint64_t *out_digest);

const char *zwrd_surface_class_name(enum zwrd_surface_class cls);

#ifdef __cplusplus
}
#endif

#endif
