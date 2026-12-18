/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zsc_internal.h"

#include <float.h>
#include <math.h>

static const double radians_per_degree = 0.017453292519943295;
static const double latent_heat_j_kg = 334000.0;

static bool finite_weather(const zwx_conditions *w)
{
    return isfinite(w->cloud_cover) && isfinite(w->rain_rate_mm_h) &&
           isfinite(w->snow_rate_mm_h) && isfinite(w->fog_density) &&
           isfinite(w->barometric_hpa);
}

static bool finite_environment(const zsc_environment *e)
{
    return isfinite(e->temp_c) && isfinite(e->solar_w_m2) && isfinite(e->shelter) &&
           isfinite(e->wind_mps.x) && isfinite(e->wind_mps.y) && isfinite(e->wind_mps.z);
}

static enum zcontract_err validate_forcing(const zwx_conditions *w,
                                          const zsc_environment *e, double dt_s)
{
    if (!w || !e || !finite_weather(w) || !finite_environment(e) || !isfinite(dt_s))
        return ZCONTRACT_INVALID_ARG;
    if (w->snow_rate_mm_h < 0.0 || dt_s < 0.0 || e->solar_w_m2 < 0.0 ||
        e->shelter < 0.0 || e->shelter > 1.0)
        return ZCONTRACT_OUT_OF_RANGE;
    return ZCONTRACT_OK;
}

static double deposition(const zsc_config *c, const zsc_environment *e, zrc_vec3 n)
{
    double slope_deg = atan2(hypot(n.x, n.z), n.y) / radians_per_degree;
    /* Treat roundoff at the repose boundary as part of the excluded slope. */
    double repose = c->max_repose_deg;
    if (n.y <= 0.0 || repose - slope_deg <= (2.0 * DBL_EPSILON) * repose || e->temp_c > 0.0)
        return 0.0;

    /* Bound wind influence at 10 m/s. A positive dot product faces downwind. */
    double scale = fmax(10.0, fmax(fabs(e->wind_mps.x), fabs(e->wind_mps.z)));
    double x = e->wind_mps.x / scale, z = e->wind_mps.z / scale;
    double downwind = (n.x * x + n.z * z) / fmax(1.0, hypot(x, z));
    double retention = 1.0 - slope_deg / repose;
    return retention * (1.0 + 0.35 * downwind) * (1.0 - e->shelter);
}

static void mix_powder(zsc_state *s, double powder_mass, double total_mass)
{
    double fresh_fraction = powder_mass / total_mass;
    double specific_volume = 1.0 / s->density_kg_m3;
    double bulk_volume_per_kg = specific_volume +
                                (1.0 / ZSC_FRESH_DENSITY - specific_volume) * fresh_fraction;
    s->density_kg_m3 = fmin(ZSC_WET_DENSITY, fmax(ZSC_FRESH_DENSITY,
                                                1.0 / bulk_volume_per_kg));
    s->albedo += (ZSC_FRESH_ALBEDO - s->albedo) * fresh_fraction;
}

static void age_and_melt(zsc_state *s, const zsc_environment *e,
                         double mass, double dt_s)
{
    /* Effective sensible heat transfer plus absorbed incident sunlight.
     * Integrate from the albedo at the beginning of this thermal step. */
    double melt_flux = (12.0 / latent_heat_j_kg) * fmax(e->temp_c, 0.0) +
                       ((1.0 - s->albedo) / latent_heat_j_kg) * e->solar_w_m2;
    double aging = -expm1(-((latent_heat_j_kg / 60000.0) * melt_flux) * dt_s);
    s->density_kg_m3 += (ZSC_WET_DENSITY - s->density_kg_m3) * aging;
    s->albedo -= (s->albedo - ZSC_WET_ALBEDO) * aging;
    s->albedo = fmax(ZSC_WET_ALBEDO, s->albedo);

    /* kg/m2 of melted snow is numerically mm of liquid water. Cap by the
     * available pack and report the average over the whole caller step. */
    double melted = fmin(mass, melt_flux * dt_s);
    s->depth_m = (mass - melted) / s->density_kg_m3;
    s->runoff_mmps = melted / dt_s;
    s->melt_rate_mps = s->runoff_mmps / s->density_kg_m3;
    if (s->depth_m == 0.0) {
        s->density_kg_m3 = 0.0;
        s->albedo = 0.0;
    }
}

static enum zcontract_err evolve(zsc_state *s, double powder_flux,
                                 const zsc_environment *e, double dt_s)
{
    double powder_mass = powder_flux * dt_s;
    if (powder_mass == 0.0 && e->temp_c <= 0.0 && e->solar_w_m2 == 0.0)
        return ZCONTRACT_OK;
    double old_mass = s->depth_m * s->density_kg_m3;
    double mass = old_mass + powder_mass;
    if (!isfinite(mass))
        return ZCONTRACT_OVERFLOW;
    if (mass == 0.0) {
        *s = (zsc_state){0};
        return ZCONTRACT_OK;
    }
    if (old_mass == 0.0) {
        s->density_kg_m3 = ZSC_FRESH_DENSITY;
        s->albedo = ZSC_FRESH_ALBEDO;
    } else if (powder_mass > 0.0) {
        mix_powder(s, powder_mass, mass);
    }
    double previous_depth = s->depth_m;
    age_and_melt(s, e, mass, dt_s);
    if (powder_mass == 0.0)
        s->depth_m = fmin(s->depth_m, previous_depth);
    return ZCONTRACT_OK;
}

enum zcontract_err zsc_step(zsc_state *state, const zsc_config *c,
                           const zwx_conditions *w, const zsc_environment *e,
                           double dt_s)
{
    enum zcontract_err err = zsc_validate(state, c);
    if (err != ZCONTRACT_OK)
        return err;
    err = validate_forcing(w, e, dt_s);
    if (err != ZCONTRACT_OK)
        return err;
    zrc_vec3 normal;
    if (!zsc_unit(e->surface_normal, &normal))
        return ZCONTRACT_INVALID_ARG;

    zsc_state next = *state;
    next.melt_rate_mps = 0.0;
    next.runoff_mmps = 0.0;
    if (zcontract_si_finite_dt(dt_s)) {
        double powder_flux = (w->snow_rate_mm_h / 3600.0) * deposition(c, e, normal);
        err = evolve(&next, powder_flux, e, dt_s);
        if (err != ZCONTRACT_OK)
            return err;
    }
    next.cover = zsc_cover(next.depth_m, c->full_cover_depth_m);
    *state = next;
    return ZCONTRACT_OK;
}
