/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zsnowfield_internal.h"

#include <math.h>

static void step_cell_thermal(struct zsnf_cell *c, double env_temp_c, double dt_s)
{
    if (c->depth_m <= 0.0) {
        c->temp_c = 0.0;
        c->liquid_water = 0.0;
        return;
    }
    double tau = fmax(120.0, 900.0 * (0.2 + c->depth_m));
    double alpha = -expm1(-dt_s / tau);
    double target_t = fmin(0.0, env_temp_c);
    c->temp_c = zsnf_clamp(c->temp_c + (target_t - c->temp_c) * alpha, -80.0, 0.0);

    /* Sub-zero refreezing converts liquid slush into denser ice-bonded crust. */
    if (env_temp_c < -0.1 && c->liquid_water > 0.0) {
        double freeze_rate = (-env_temp_c) * 4.5e-4 * dt_s;
        double frozen = fmin(c->liquid_water, freeze_rate);
        c->liquid_water = fmax(0.0, c->liquid_water - frozen);
        c->density_kg_m3 = zsnf_clamp(c->density_kg_m3 + frozen * 140.0, 80.0, 750.0);
        c->compaction = zsnf_clamp(c->compaction + frozen * 0.35, 0.0, 1.0);
    }
}

static enum zcontract_err step_one_cell(const struct zsnf_field *field,
                                        struct zsnf_cell *c,
                                        const zwx_conditions *weather,
                                        const zsc_environment *env,
                                        double dt_s,
                                        double *out_added_kg,
                                        double *out_melted_kg)
{
    double area = zsnf_cell_area(field);
    double old_mass = zsnf_cell_mass_kg(field, c);
    double extra_density = (c->density_kg_m3 > 450.0) ? c->density_kg_m3 : 0.0;

    /* Bridge cell into zsnowcover's [120, 450] kg/m3 domain with identical mass. */
    zsc_state zs = {0};
    if (old_mass > 0.0) {
        double bridged_d = zsnf_clamp(c->density_kg_m3, 120.0, 450.0);
        zs.density_kg_m3 = bridged_d;
        zs.depth_m = old_mass / (bridged_d * area);
        zs.albedo = zsnf_clamp(c->albedo > 0.0 ? c->albedo : 0.78, 0.55, 0.85);
    }

    enum zcontract_err err = zsc_step(&zs, &field->cfg.snowcover, weather, env, dt_s);
    if (err != ZCONTRACT_OK) return err;

    double new_mass = zs.depth_m * zs.density_kg_m3 * area;
    double runoff_kg = zs.runoff_mmps * dt_s * area;
    double added_kg = (new_mass + runoff_kg) - old_mass;
    if (added_kg < 0.0) {
        runoff_kg += -added_kg;
        added_kg = 0.0;
    }

    if (new_mass <= 1.0e-12) {
        runoff_kg += new_mass;
        c->depth_m = 0.0;
        c->density_kg_m3 = 0.0;
        c->compaction = 0.0;
        c->temp_c = 0.0;
        c->liquid_water = 0.0;
        c->albedo = 0.0;
    } else {
        double dens = zs.density_kg_m3;
        if (extra_density > 450.0) {
            double kept_frac = old_mass / fmax(old_mass + added_kg, 1.0e-12);
            dens = zsnf_clamp(extra_density * kept_frac + 120.0 * (1.0 - kept_frac),
                              120.0, 750.0);
        }
        c->density_kg_m3 = dens;
        c->depth_m = new_mass / (dens * area);
        c->albedo = zs.albedo;
        c->compaction = zsnf_clamp((dens - 120.0) / 530.0, 0.0, 1.0);
        if (runoff_kg > 0.0) {
            double wet_bump = zsnf_clamp(runoff_kg / fmax(new_mass, 1.0e-6), 0.0, 0.25);
            c->liquid_water = zsnf_clamp(c->liquid_water + 0.5 * wet_bump, 0.0, 0.45);
        }
        step_cell_thermal(c, env->temp_c, dt_s);
        c->depth_m = new_mass / (c->density_kg_m3 * area);
    }

    *out_added_kg = added_kg;
    *out_melted_kg = runoff_kg;
    return ZCONTRACT_OK;
}

enum zcontract_err zsnf_step_weather(struct zsnf_field *field,
                                     const zwx_conditions *weather,
                                     const zsc_environment *env,
                                     double dt_s)
{
    if (!zsnf_field_valid(field) || !weather || !env) return ZCONTRACT_INVALID_ARG;
    if (!isfinite(dt_s) || dt_s < 0.0) return ZCONTRACT_OUT_OF_RANGE;

    /* Probe zsnowcover validation first so invalid weather/env never mutates field. */
    zsc_state probe = {0};
    enum zcontract_err check = zsc_step(&probe, &field->cfg.snowcover, weather, env, dt_s);
    if (check != ZCONTRACT_OK) return check;

    size_t count = (size_t)field->cfg.width * (size_t)field->cfg.height;
    double add_sum = 0.0, add_c = 0.0;
    double melt_sum = 0.0, melt_c = 0.0;

    for (size_t i = 0; i < count; ++i) {
        double a = 0.0, m = 0.0;
        enum zcontract_err err = step_one_cell(field, &field->cells[i],
                                               weather, env, dt_s, &a, &m);
        if (err != ZCONTRACT_OK) return err;
        double ya = a - add_c;
        double ta = add_sum + ya;
        add_c = (ta - add_sum) - ya;
        add_sum = ta;

        double ym = m - melt_c;
        double tm = melt_sum + ym;
        melt_c = (tm - melt_sum) - ym;
        melt_sum = tm;
    }

    field->ledger.added_snowfall_kg += add_sum;
    field->ledger.melted_runoff_kg += melt_sum;
    return zsnf_recompute_mass(field);
}
