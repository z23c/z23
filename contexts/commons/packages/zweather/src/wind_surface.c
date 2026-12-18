// SPDX-License-Identifier: Apache-2.0
#include "zwx_internal.h"

static bool bounded(zwx_vec3 v, double limit)
{
    return zwx_range(v.x, -limit, limit) && zwx_range(v.y, -limit, limit)
        && zwx_range(v.z, -limit, limit);
}

bool zwx_wind(zwx_vec3 p, double time_s, zwx_vec3 mean, double gust, zwx_vec3 *out)
{
    if (!out || !bounded(p, 1e9) || !bounded(mean, 1000) ||
        !zwx_range(time_s, -1e12, 1e12) || !zwx_range(gust, 0, 1000))
        return false;

    // Neutral logarithmic profile, 3 cm roughness length.
    double shear = log1p(fmax(p.y, 0) / 0.03) / log1p(10 / 0.03);
    double a = sin(0.07 * p.x + 0.04 * p.z - 0.63 * time_s);
    double b = cos(0.23 * p.z - 0.12 * p.y + 1.73 * time_s);
    double c = sin(0.31 * p.y + 0.51 * p.x - 3.17 * time_s);
    *out = (zwx_vec3){mean.x * shear + gust * (0.6 * a + 0.4 * b),
                      mean.y + gust * (0.2 * b + 0.1 * c),
                      mean.z * shear + gust * (0.5 * c - 0.5 * a)};
    return true;
}

bool zwx_valid(const zwx_conditions *c)
{
    return c && zwx_range(c->cloud_cover, 0, 1) && zwx_range(c->fog_density, 0, 1)
        && zwx_range(c->rain_rate_mm_h, 0, 1000) && zwx_range(c->snow_rate_mm_h, 0, 1000)
        && zwx_range(c->barometric_hpa, 0, 1200);
}

static bool valid_surface(const zwx_surface *s)
{
    return s && zwx_range(s->wetness, 0, 1) && zwx_range(s->puddle_depth, 0, 1)
        && zwx_range(s->snow_depth_m, 0, 1e6);
}

// Exact solution of dX = (fill * (1-X) - loss * X) dh for constant forcing.
static double reservoir(double x, double fill, double loss, double hours)
{
    double rate = fill + loss;
    if (rate == 0)
        return x;
    return zwx_unit(x + (fill / rate - x) * -expm1(-hours * rate));
}

bool zwx_integrate(zwx_surface *s, const zwx_conditions *c,
                   double temperature_c, double sunlight, double wind_m_s, double dt_s)
{
    if (!valid_surface(s) || !zwx_valid(c) || !zwx_range(temperature_c, -150, 150)
        || !zwx_range(sunlight, 0, 1) || !zwx_range(wind_m_s, 0, 1000)
        || !zwx_range(dt_s, 0, 86400))
        return false;

    double hours = dt_s / 3600;
    double snow = s->snow_depth_m * 100 + c->snow_rate_mm_h * hours;
    double melt = fmin(snow, 0.3 * fmax(temperature_c, 0) * hours);
    double depth = (snow - melt) / 100;
    if (depth > 1e6)
        return false;
    double water = c->rain_rate_mm_h + (hours > 0 ? melt / hours : 0);
    double evap = 0.04 + 0.65 * sunlight + 0.055 * wind_m_s;
    s->snow_depth_m = depth;
    s->wetness = reservoir(s->wetness, water / 2, evap, hours);
    s->puddle_depth = reservoir(s->puddle_depth, water / 12, 0.5 + evap, hours);
    double cover = zwx_unit(depth / 0.04);
    s->roughness = 0.8 - 0.5 * s->wetness - 0.2 * s->puddle_depth;
    s->grip = (1 - 0.35 * s->wetness - 0.3 * s->puddle_depth) * (1 - 0.6 * cover);
    return true;
}
