/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zsnowpush_internal.h"

#include <math.h>
#include <string.h>

double zsnp_clamp(double v, double lo, double hi)
{
    if (v < lo) return lo;
    if (v > hi) return hi;
    return v;
}

bool zsnp_finite_in(double v, double lo, double hi)
{
    return isfinite(v) && v >= lo && v <= hi;
}

static bool vec2_finite(struct zplw_vec2 v)
{
    return isfinite(v.x) && isfinite(v.y);
}

static bool footprint_valid(const struct zplw_footprint *fp)
{
    if (!vec2_finite(fp->prev_left) || !vec2_finite(fp->prev_right)) return false;
    if (!vec2_finite(fp->curr_left) || !vec2_finite(fp->curr_right)) return false;
    if (!vec2_finite(fp->forward_dir) || !vec2_finite(fp->cast_dir)) return false;
    for (int i = 0; i < 4; ++i) {
        if (!vec2_finite(fp->quad[i])) return false;
    }
    return isfinite(fp->aabb_min_x) && isfinite(fp->aabb_min_y)
        && isfinite(fp->aabb_max_x) && isfinite(fp->aabb_max_y)
        && isfinite(fp->swept_area_m2) && isfinite(fp->effective_width_m)
        && isfinite(fp->cut_height_m);
}

bool zsnp_field_valid(const struct zsnf_field *field)
{
    if (!field || !field->cells) return false;
    if (zsnf_validate_config(&field->cfg) != ZCONTRACT_OK) return false;
    size_t count = (size_t)field->cfg.width * (size_t)field->cfg.height;
    return count > 0 && field->cell_capacity >= count;
}

bool zsnp_plow_valid(const struct zplw_state *plow)
{
    if (!plow || !isfinite(plow->angle_rad)) return false;
    return footprint_valid(&plow->footprint);
}

struct zsnp_config zsnp_default_config(void)
{
    return (struct zsnp_config){
        .max_carry_kg = 320.0,
        .cast_offset_m = 0.65,
        .cast_spread_m = 0.90,
        .min_repose_deg = 34.0,
        .max_repose_deg = 50.0,
        .repose_iterations = 3,
        .repose_margin_cells = 4,
        .shear_strength_pa = 3600.0,
        .snow_friction_mu = 0.22,
        .compaction_gain = 0.35,
        .enable_mpm_kernel = true
    };
}

enum zcontract_err zsnp_validate_config(const struct zsnp_config *cfg)
{
    if (!cfg) return ZCONTRACT_INVALID_ARG;
    if (!zsnp_finite_in(cfg->max_carry_kg, 10.0, 20000.0)) return ZCONTRACT_OUT_OF_RANGE;
    if (!zsnp_finite_in(cfg->cast_offset_m, 0.05, 5.0)) return ZCONTRACT_OUT_OF_RANGE;
    if (!zsnp_finite_in(cfg->cast_spread_m, 0.1, 6.0)) return ZCONTRACT_OUT_OF_RANGE;
    if (!zsnp_finite_in(cfg->min_repose_deg, 10.0, 80.0)) return ZCONTRACT_OUT_OF_RANGE;
    if (!zsnp_finite_in(cfg->max_repose_deg, cfg->min_repose_deg, 85.0))
        return ZCONTRACT_OUT_OF_RANGE;
    if (cfg->repose_iterations > 32u || cfg->repose_margin_cells > 32u)
        return ZCONTRACT_OUT_OF_RANGE;
    if (!zsnp_finite_in(cfg->shear_strength_pa, 100.0, 2.0e5))
        return ZCONTRACT_OUT_OF_RANGE;
    if (!zsnp_finite_in(cfg->snow_friction_mu, 0.01, 1.5)) return ZCONTRACT_OUT_OF_RANGE;
    if (!zsnp_finite_in(cfg->compaction_gain, 0.0, 1.0)) return ZCONTRACT_OUT_OF_RANGE;
    return ZCONTRACT_OK;
}

enum zcontract_err zsnp_init(const struct zsnp_config *cfg,
                             struct zsnp_solver *solver)
{
    if (!cfg || !solver) return ZCONTRACT_INVALID_ARG;
    enum zcontract_err err = zsnp_validate_config(cfg);
    if (err != ZCONTRACT_OK) return err;

    memset(solver, 0, sizeof(*solver));
    solver->carry_density_kg_m3 = 200.0;
    solver->carry_temp_c = -3.0;
    solver->mpm_hardening = 1.0;
    zsnp_mpm_reset(solver);
    return ZCONTRACT_OK;
}

enum zcontract_err zsnp_step(const struct zsnp_config *cfg,
                             const struct zplw_state *plow,
                             double forward_speed_m_s,
                             double dt_s,
                             struct zsnf_field *field,
                             struct zsnp_solver *solver,
                             struct zsnp_reaction *out_reaction)
{
    if (!cfg || !plow || !field || !solver) return ZCONTRACT_INVALID_ARG;
    if (!zsnp_field_valid(field)) return ZCONTRACT_INVALID_ARG;
    enum zcontract_err err = zsnp_validate_config(cfg);
    if (err != ZCONTRACT_OK) return err;
    if (!zsnp_plow_valid(plow)) return ZCONTRACT_OUT_OF_RANGE;
    if (!zsnp_finite_in(forward_speed_m_s, -60.0, 60.0)) return ZCONTRACT_OUT_OF_RANGE;
    if (!zsnp_finite_in(dt_s, 1.0e-5, 0.5)) return ZCONTRACT_OUT_OF_RANGE;

    uint32_t dirty[4] = { 0, 0, 0, 0 };
    struct zsnp_reaction rx = { .mpm_hardening = solver->mpm_hardening };
    zsnp_sweep_and_cast(cfg, plow, forward_speed_m_s, dt_s, field, solver, dirty, &rx);

    if (dirty[2] > dirty[0] && dirty[3] > dirty[1] && cfg->repose_iterations > 0) {
        double moved = 0.0;
        err = zsnp_relax_region(cfg, field, dirty[0], dirty[1],
                                dirty[2], dirty[3], &moved);
        if (err != ZCONTRACT_OK) return err;
        rx.avalanche_mass_kg = moved;
        solver->total_avalanche_kg += moved;
    }

    if (out_reaction) *out_reaction = rx;
    return ZCONTRACT_OK;
}

struct zplw_snow_resistance zsnp_to_plow_resistance(const struct zsnp_reaction *r)
{
    if (!r) return (struct zplw_snow_resistance){0};
    return (struct zplw_snow_resistance){
        .drag_n = fmax(0.0, r->drag_n),
        .side_n = r->side_n,
        .lift_n = r->lift_n,
        .cop_offset_m = r->cop_offset_m
    };
}

double zsnp_conservation_error_kg(const struct zsnf_field *field,
                                  const struct zsnp_solver *solver)
{
    if (!zsnp_field_valid(field) || !solver) return NAN;
    double actual = field->ledger.current_mass_kg + solver->carry_mass_kg;
    double expected = field->ledger.initial_mass_kg
                    + field->ledger.added_snowfall_kg
                    - field->ledger.melted_runoff_kg
                    - field->ledger.exported_mass_kg;
    return fabs(actual - expected);
}

uint64_t zsnp_digest(const struct zsnp_solver *solver)
{
    if (!solver) return 0;
    struct zcontract_digest d;
    zcontract_digest_init(&d);
    (void)zcontract_digest_update(&d, solver, sizeof(*solver));
    return zcontract_digest_finish(&d);
}
