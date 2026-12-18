/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zws_internal.h"

bool zws_unit_vector(zrc_vec3 v, zrc_vec3 *out)
{
    if (!isfinite(v.x) || !isfinite(v.y) || !isfinite(v.z))
        return false;

    double scale = fmax(fabs(v.x), fmax(fabs(v.y), fabs(v.z)));
    if (scale == 0)
        return false;

    v = (zrc_vec3){v.x / scale, v.y / scale, v.z / scale};
    double inv = 1.0 / sqrt(v.x * v.x + v.y * v.y + v.z * v.z);
    *out = (zrc_vec3){v.x * inv, v.y * inv, v.z * inv};
    return true;
}

bool zws_state_valid(const zws_state *state)
{
    return state && zws_fraction(state->wetness)
        && zws_nonnegative(state->puddle_depth_mm);
}

bool zws_pool_capacity(const zws_surface *surface, double *capacity_mm)
{
    zrc_vec3 normal;
    if (!surface || !zws_fraction(surface->porosity)
        || !zws_fraction(surface->shelter) || !zws_nonnegative(surface->cavity_mm)
        || !(surface->puddle_max_slope_deg >= 0 && surface->puddle_max_slope_deg <= 90)
        || !zws_unit_vector(surface->geometric_normal, &normal))
        return false;

    *capacity_mm = 0;
    if (normal.y > 0) {
        double slope_deg = atan2(hypot(normal.x, normal.z), normal.y)
            * (180.0 / 3.14159265358979323846);
        if (slope_deg <= surface->puddle_max_slope_deg)
            *capacity_mm = surface->cavity_mm;
    }
    return true;
}

static bool air_valid(const zws_air *air)
{
    if (!air || !zws_fraction(air->humidity) || !isfinite(air->temperature_c)
        || !zws_nonnegative(air->wind_m_s))
        return false;

    const zwx_conditions *weather = &air->weather;
    return zws_fraction(weather->cloud_cover) && zws_fraction(weather->fog_density)
        && zws_nonnegative(weather->rain_rate_mm_h)
        && zws_nonnegative(weather->snow_rate_mm_h)
        && zws_nonnegative(weather->barometric_hpa);
}

static double evaporation_mm_s(const zws_air *air)
{
    /* Visual drying calibration. Wind and warmth accelerate evaporation up to
     * the response limits; cloud cover reduces the radiative contribution. */
    double warmth = fmin(fmax(air->temperature_c, 0), 40) / 40;
    double breeze = fmin(air->wind_m_s, 15) / 15;
    double sun = 1 - air->weather.cloud_cover;
    return (1 - air->humidity) * (0.001 + 0.004 * warmth + 0.005 * breeze
                                 + 0.004 * sun);
}

static double integrate(double value, double rate, double dt, double cap)
{
    /* Use the time to each bound before multiplying to avoid overflow. */
    if (rate > 0 && dt >= (cap - value) / rate)
        return cap;
    if (rate < 0 && dt >= value / -rate)
        return 0;
    return fmin(cap, fmax(0, value + rate * dt));
}

enum zcontract_err zws_step(zws_state *state, const zws_surface *surface,
                            const zws_air *air, double dt_s)
{
    double capacity_mm;
    if (!zws_state_valid(state) || !zws_pool_capacity(surface, &capacity_mm)
        || !air_valid(air) || !zws_nonnegative(dt_s))
        return ZCONTRACT_INVALID_ARG;
    if (dt_s == 0)
        return ZCONTRACT_OK;

    double rain = (air->weather.rain_rate_mm_h / 3600) * (1 - surface->shelter);
    double evap = evaporation_mm_s(air);
    double wetting = rain - evap / (1 + surface->porosity);
    double pooling = rain * (1 - 0.5 * surface->porosity) - evap;
    *state = (zws_state){
        .wetness = integrate(state->wetness, wetting / 0.8, dt_s, 1),
        .puddle_depth_mm = integrate(fmin(state->puddle_depth_mm, capacity_mm),
                                     pooling, dt_s, capacity_mm)
    };
    return ZCONTRACT_OK;
}
