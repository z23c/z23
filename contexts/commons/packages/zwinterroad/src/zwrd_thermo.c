/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zwrd_internal.h"

/* Empirical NaCl-H2O liquidus curve fit:
 *   f = 0.00  ->  0.00 C
 *   f = 0.10  -> -6.56 C
 *   f = 0.20  -> -16.46 C
 *   f = 0.233 -> -21.10 C (eutectic minimum)
 * Excess solid salt above 23.3% buffers the solution at the eutectic point. */
enum zcontract_err zwrd_nacl_freezing_point_c(double brine_mass_frac,
                                              double *out_temp_c)
{
    if (!out_temp_c || !zwrd_finite_range(brine_mass_frac, 0.0, 1.0)) {
        return ZCONTRACT_INVALID_ARG;
    }
    double f = brine_mass_frac;
    if (f > ZWRD_EUTECTIC_FRAC) f = ZWRD_EUTECTIC_FRAC;
    /* T(f) = -58.5*f - 102.0*f^2 - 150.0*f^3, clamped to eutectic -21.1 C */
    double t = -(58.5 * f + 102.0 * f * f + 150.0 * f * f * f);
    if (t < ZWRD_EUTECTIC_TEMP_C) t = ZWRD_EUTECTIC_TEMP_C;
    if (f <= 0.0) t = 0.0;
    *out_temp_c = t;
    return ZCONTRACT_OK;
}

enum zcontract_err zwrd_cell_brine_fraction(const struct zwrd_cell *cell,
                                            double *out_frac)
{
    if (!zwrd_cell_valid(cell) || !out_frac) return ZCONTRACT_INVALID_ARG;
    if (cell->salt_g_m2 <= 1e-9) {
        *out_frac = 0.0;
        return ZCONTRACT_OK;
    }
    /* Liquid water + liquid fraction of slush (60%) + thin melt film when salt touches snow. */
    double liquid_g = (cell->water_kg_m2 + 0.60 * cell->slush_kg_m2) * 1000.0;
    if (liquid_g < 20.0 && (cell->snow_kg_m2 > 1e-6 || cell->black_ice_kg_m2 > 1e-6)) {
        /* Hygroscopic brine film nucleates on dry/frozen surfaces when salt is applied. */
        liquid_g = 20.0;
    }
    if (liquid_g <= 1e-9) {
        *out_frac = 0.0;
        return ZCONTRACT_OK;
    }
    double frac = cell->salt_g_m2 / (cell->salt_g_m2 + liquid_g);
    *out_frac = zwrd_clamp(frac, 0.0, ZWRD_EUTECTIC_FRAC);
    return ZCONTRACT_OK;
}

static void zwrd_update_temperature(struct zwrd_cell *c, const struct zwrd_env *env, double dt_s)
{
    double h_conv = 8.0 + 3.8 * env->wind_mps;
    double q_air = h_conv * (env->air_temp_c - c->surface_temp_c);
    double q_sub = 12.0 * (env->road_subbase_temp_c - c->surface_temp_c);
    double albedo_abs = (c->snow_kg_m2 > 0.5) ? 0.30 : 0.85;
    double q_net = q_air + q_sub + env->solar_w_m2 * albedo_abs + env->traffic_heat_w_m2;
    /* Effective road surface heat capacity ~ 18000 J/(m^2*K). */
    double dtemp = (q_net / 18000.0) * dt_s;
    c->surface_temp_c = zwrd_clamp(c->surface_temp_c + dtemp, -55.0, 55.0);
}

static void zwrd_clamp_cell_masses(struct zwrd_cell *c)
{
    c->snow_kg_m2 = zwrd_clamp(c->snow_kg_m2, 0.0, 500.0);
    c->slush_kg_m2 = zwrd_clamp(c->slush_kg_m2, 0.0, 500.0);
    c->water_kg_m2 = zwrd_clamp(c->water_kg_m2, 0.0, 500.0);
    c->black_ice_kg_m2 = zwrd_clamp(c->black_ice_kg_m2, 0.0, 500.0);
}

static void zwrd_apply_melting(struct zwrd_cell *c, double superheat_c, double dt_s)
{
    /* Salt-assisted snow/ice melting into slush, then slush into liquid water. */
    double salt_boost = 1.0 + zwrd_clamp(c->salt_g_m2 / 25.0, 0.0, 4.0);
    double power_w = 24.0 * superheat_c * salt_boost;
    double melt_cap_kg = (power_w * dt_s) / ZWRD_LATENT_FUSION_J_KG;

    /* 1. Melt black ice directly into liquid water first (thin sheet). */
    double ice_melt = (c->black_ice_kg_m2 < melt_cap_kg) ? c->black_ice_kg_m2 : melt_cap_kg;
    c->black_ice_kg_m2 -= ice_melt;
    c->water_kg_m2 += ice_melt;
    melt_cap_kg -= ice_melt;

    /* 2. Melt snow into slush (takes 0.55x latent heat to form wet slush). */
    double snow_melt = (c->snow_kg_m2 < melt_cap_kg * 1.4) ? c->snow_kg_m2 : melt_cap_kg * 1.4;
    c->snow_kg_m2 -= snow_melt;
    c->slush_kg_m2 = zwrd_clamp(c->slush_kg_m2 + snow_melt, 0.0, 500.0);

    /* 3. Melt slush into liquid water. */
    double slush_melt = (c->slush_kg_m2 < melt_cap_kg) ? c->slush_kg_m2 : melt_cap_kg;
    c->slush_kg_m2 -= slush_melt;
    c->water_kg_m2 += slush_melt;

    zwrd_clamp_cell_masses(c);
}

static void zwrd_apply_refreezing(struct zwrd_cell *c, double subcool_c, double dt_s)
{
    /* Liquid water refreezes into slick black ice; slush freezes into packed snow/ice crust. */
    double freeze_power_w = 28.0 * subcool_c;
    double freeze_cap_kg = (freeze_power_w * dt_s) / ZWRD_LATENT_FUSION_J_KG;

    double water_freeze = (c->water_kg_m2 < freeze_cap_kg) ? c->water_kg_m2 : freeze_cap_kg;
    c->water_kg_m2 -= water_freeze;
    c->black_ice_kg_m2 += water_freeze;
    freeze_cap_kg -= water_freeze;

    double slush_freeze = (c->slush_kg_m2 < freeze_cap_kg) ? c->slush_kg_m2 : freeze_cap_kg;
    c->slush_kg_m2 -= slush_freeze;
    c->snow_kg_m2 += 0.65 * slush_freeze;
    c->black_ice_kg_m2 += 0.35 * slush_freeze;

    zwrd_clamp_cell_masses(c);
}

static void zwrd_apply_drainage(struct zwrd_cell *c, double dt_s)
{
    /* Asphalt macrotexture retains a 0.15 mm capillary wet film; excess drains via crossfall. */
    if (c->water_kg_m2 <= 0.15 || c->drainage_rate_s <= 0.0) return;
    double excess = c->water_kg_m2 - 0.15;
    double drain_frac = 1.0 - exp(-c->drainage_rate_s * dt_s);
    double drained = excess * drain_frac;
    double wash_ratio = drained / (c->water_kg_m2 + 1e-6);
    c->water_kg_m2 -= drained;
    /* Dissolved brine drains proportionally with runoff water. */
    c->salt_g_m2 *= (1.0 - 0.85 * zwrd_clamp(wash_ratio, 0.0, 1.0));
    if (c->salt_g_m2 < 1e-6) c->salt_g_m2 = 0.0;
}

enum zcontract_err zwrd_cell_step(struct zwrd_cell *cell,
                                  const struct zwrd_env *env,
                                  double dt_s)
{
    if (!zwrd_cell_valid(cell) || !zwrd_env_valid(env) ||
        !zwrd_finite_range(dt_s, 0.0, 3600.0)) {
        return ZCONTRACT_INVALID_ARG;
    }
    if (dt_s == 0.0) return ZCONTRACT_OK;

    cell->snow_kg_m2 = zwrd_clamp(cell->snow_kg_m2 + env->snowfall_rate_kg_m2_s * dt_s, 0.0, 500.0);
    zwrd_update_temperature(cell, env, dt_s);

    double brine_frac = 0.0;
    double t_freeze = 0.0;
    (void)zwrd_cell_brine_fraction(cell, &brine_frac);
    (void)zwrd_nacl_freezing_point_c(brine_frac, &t_freeze);

    double delta_t = cell->surface_temp_c - t_freeze;
    if (delta_t > 0.01) {
        zwrd_apply_melting(cell, delta_t, dt_s);
    } else if (delta_t < -0.01) {
        zwrd_apply_refreezing(cell, -delta_t, dt_s);
    }
    zwrd_apply_drainage(cell, dt_s);
    return ZCONTRACT_OK;
}

enum zcontract_err zwrd_grid_step(struct zwrd_grid *grid,
                                  const struct zwrd_env *env,
                                  double dt_s)
{
    if (!zwrd_grid_valid(grid) || !zwrd_env_valid(env) ||
        !zwrd_finite_range(dt_s, 0.0, 3600.0)) {
        return ZCONTRACT_INVALID_ARG;
    }
    uint32_t total = grid->width * grid->height;
    for (uint32_t i = 0; i < total; ++i) {
        enum zcontract_err err = zwrd_cell_step(&grid->cells[i], env, dt_s);
        if (err != ZCONTRACT_OK) return err;
    }
    grid->sim_time_s += dt_s;
    return ZCONTRACT_OK;
}
