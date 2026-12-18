/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zweatherlight/zweatherlight.h"

#include <math.h>
#include <zatmosphere/zatmosphere.h>

static bool range(double value, double lo, double hi)
{
    return value >= lo && value <= hi;
}

static double unit(double value)
{
    return fmin(1, fmax(0, value));
}

static double blend(double a, double b, double w)
{
    return a + (b - a) * w;
}

static bool vector_limit(zw_vec v, double limit)
{
    return range(v.x, -limit, limit) && range(v.y, -limit, limit) &&
           range(v.z, -limit, limit);
}

static bool weather_valid(const zwl_weather *w)
{
    return w && vector_limit(w->wind_m_s, 100) && range(w->temp_c, -100, 100) &&
           range(w->humidity, 0, 1) && range(w->cloud_cover, 0, 1) &&
           range(w->precipitation, 0, 1);
}

static zwl_weather blend_weather(zwl_weather a, zwl_weather b, double w)
{
    return (zwl_weather){
        .wind_m_s = {blend(a.wind_m_s.x, b.wind_m_s.x, w),
                     blend(a.wind_m_s.y, b.wind_m_s.y, w),
                     blend(a.wind_m_s.z, b.wind_m_s.z, w)},
        .temp_c = blend(a.temp_c, b.temp_c, w),
        .humidity = blend(a.humidity, b.humidity, w),
        .cloud_cover = blend(a.cloud_cover, b.cloud_cover, w),
        .precipitation = blend(a.precipitation, b.precipitation, w),
    };
}

static bool wind_at(const zwl_state *s, uint32_t seed, zw_vec p, zw_vec *wind, zw_vec *gust)
{
    zw_vec mean = s->weather.wind_m_s;
    double shear;
    if (!zw_log_wind(fmax(0, p.y), 0.1, 1, log1p(100), &shear) ||
        !zw_curl((zw_vec){p.x / 80, p.y / 80, p.z / 80}, s->elapsed_s / 12,
                 seed, (zw_wall){0}, gust))
        return false;

    double strength = 0.12 * hypot(mean.x, mean.z) * (1 + s->weather.precipitation);
    *gust = (zw_vec){gust->x * strength, gust->y * strength, gust->z * strength};
    *wind = (zw_vec){mean.x * shear + gust->x, mean.y + gust->y, mean.z * shear + gust->z};
    return true;
}

static void sea_state(zwl_state *s, uint32_t seed)
{
    static const double thresholds[] = {0.3, 1.6, 3.4, 5.5, 8, 10.8,
                                        13.9, 17.2, 20.8, 24.5, 28.5, 32.7};
    double x = s->wind_reference_m_s.x, z = s->wind_reference_m_s.z;
    double speed = hypot(x, z);
    s->ocean = (zoc_ocean){.length = 256, .wind_x = x, .wind_z = z,
                          .amplitude = 0.004, .damping = 0.2, .lambda = 1, .seed = seed};
    s->significant_wave_height_m = 0.21 * speed * speed / 9.81;
    s->beaufort = 0;
    while (s->beaufort < sizeof thresholds / sizeof *thresholds &&
           speed >= thresholds[s->beaufort])
        ++s->beaufort;
}

static bool lighting(const zwl_env *e, zwl_state *s)
{
    const zwl_config *c = &e->config;
    if (!zwx_ephemeris(c->latitude_deg, c->longitude_deg, s->day_of_year,
                       s->utc_seconds, &s->sky))
        return false;

    zwx_vec3 sun = s->sky.sun;
    zsky_vec sky_sun = {sun.x, sun.z, sun.y};
    zsky_result zenith;
    struct zatm_planet_cfg planet;
    zatm_earth_default(&planet);
    /* Match zsky_view's unit incident irradiance in each linear RGB channel. */
    planet.sun_intensity = 1;
    /* Use a horizontal view facing across the sun to exclude its disk. */
    float horizon[3], transmission[3];
    struct zatm_vec3 pos = {0, planet.planet_radius_m + (float)c->altitude_m, 0};
    struct zatm_vec3 light = {(float)sun.x, (float)sun.y, (float)sun.z};
    struct zatm_vec3 across = {light.z, 0, -light.x};
    if (across.x == 0 && across.z == 0)
        across.x = 1;
    if (!zsky_sun(&e->tables, c->altitude_m, fmin(1, fmax(-1, sun.y)), &s->clear_sun) ||
        !zsky_view(&e->tables, c->altitude_m, (zsky_vec){0, 0, 1}, sky_sun,
                   500000, true, &zenith) ||
        !zatm_eval_sky(&planet, pos, across, light,
                      32, 16, horizon, transmission))
        return false;

    double cover = s->weather.cloud_cover;
    double daylight = unit(sun.y / 0.02);
    s->cloud_transmission = exp(-2.8 * cover * cover / fmax(sun.y, 0.15));
    double diffuse = blend(1, 0.42, cover);
    for (unsigned k = 0; k < 3; ++k) {
        s->clear_sun.c[k] *= daylight;
        s->direct_sun.c[k] = s->clear_sun.c[k] * s->cloud_transmission;
        s->sky_zenith.c[k] = diffuse * zenith.light.c[k];
        s->sky_horizon.c[k] = diffuse * horizon[k];
        s->horizon_transmission.c[k] = transmission[k];
    }
    return true;
}

static bool derive(const zwl_env *e, zwl_state *s)
{
    zw_vec gust;
    if (!lighting(e, s) ||
        !wind_at(s, e->config.seed, (zw_vec){0, 10, 0}, &s->wind_reference_m_s, &gust))
        return false;

    const zwl_weather *w = &s->weather;
    s->conditions = (zwx_conditions){
        .cloud_cover = w->cloud_cover,
        .rain_rate_mm_h = w->temp_c > 0 ? 80 * w->precipitation : 0,
        .snow_rate_mm_h = w->temp_c <= 0 ? 24 * w->precipitation : 0,
        .fog_density = unit(0.65 * w->humidity * w->humidity + 0.5 * w->precipitation),
        .barometric_hpa = blend(1015, 985, w->cloud_cover),
    };
    s->fog_extinction = 0.00005 + 0.008 * s->conditions.fog_density;
    s->fog_height_falloff = 1 / blend(70, 240, w->precipitation);
    sea_state(s, e->config.seed);
    return true;
}

bool zwl_init(zwl_env *e, const zwl_config *c, const zwl_weather *initial)
{
    if (!e || !c || !weather_valid(initial) || !range(c->altitude_m, 0, 20000) ||
        !range(c->response_s, 0, 86400))
        return false;

    zwl_state s = {.day_of_year = c->day_of_year, .utc_seconds = c->utc_seconds,
                   .weather = *initial};
    zwx_sky sky;
    if (!zwx_ephemeris(c->latitude_deg, c->longitude_deg, s.day_of_year, s.utc_seconds, &sky))
        return false;

    e->ready = false;
    e->config = *c;
    if (!zsky_build(&e->tables, sizeof e->tables) || !derive(e, &s))
        return false;
    e->state = s;
    e->ready = true;
    return true;
}

static double luminance(zsky_rgb rgb)
{
    return 0.2126 * rgb.c[0] + 0.7152 * rgb.c[1] + 0.0722 * rgb.c[2];
}

static bool integrate_surface(zwl_state *s, double dt)
{
    /* Snow water drains away on thaw. Track liquid film and snow separately. */
    zwx_surface film = {.wetness = s->wetness};
    zwx_surface snow = {.snow_depth_m = s->snow_depth_m};
    zwx_conditions c = s->conditions;
    double snow_rate = c.snow_rate_mm_h;
    c.snow_rate_mm_h = 0;
    double sun = unit(luminance(s->direct_sun) * fmax(0, s->sky.sun.y));
    double wind = hypot(s->weather.wind_m_s.x, s->weather.wind_m_s.z);
    if (!zwx_integrate(&film, &c, s->weather.temp_c, sun, wind, dt))
        return false;
    c.rain_rate_mm_h = 0;
    c.snow_rate_mm_h = snow_rate;
    if (!zwx_integrate(&snow, &c, s->weather.temp_c, sun, wind, dt))
        return false;
    s->wetness = unit(film.wetness);
    s->snow_depth_m = snow.snow_depth_m;
    s->snow = unit(snow.snow_depth_m / 0.04);
    return true;
}

bool zwl_step(zwl_env *e, const zwl_weather *target, double dt_s)
{
    if (!e || !e->ready || !weather_valid(target) || !range(dt_s, 0, 86400))
        return false;
    if (dt_s == 0)
        return true;
    if (e->state.epoch == UINT64_MAX || e->state.elapsed_s + dt_s > 1e9)
        return false;

    zwl_state s = e->state;
    double tau = e->config.response_s;
    double w = tau > 0 ? -expm1(-dt_s / tau) : 1;
    s.weather = blend_weather(s.weather, *target, w);
    ++s.epoch;
    s.elapsed_s += dt_s;
    double until_midnight = 86400 - s.utc_seconds;
    if (dt_s >= until_midnight) {
        s.utc_seconds = dt_s - until_midnight;
        s.day_of_year = s.day_of_year % 366 + 1;
    } else {
        s.utc_seconds = fmin(nextafter(86400, 0), s.utc_seconds + dt_s);
    }
    if (!derive(e, &s) || !integrate_surface(&s, dt_s))
        return false;
    s.cloud_offset_x_m += 0.5 * (e->state.wind_reference_m_s.x + s.wind_reference_m_s.x) * dt_s;
    s.cloud_offset_z_m += 0.5 * (e->state.wind_reference_m_s.z + s.wind_reference_m_s.z) * dt_s;
    e->state = s;
    return true;
}

static double cloud_shadow(const zwl_env *e, zw_vec p)
{
    const zwl_state *s = &e->state;
    zclouds_scene clouds = zclouds_default();
    double base = clouds.shell.base - clouds.shell.ground;
    double span = clouds.shell.top - clouds.shell.base;
    if (p.y >= base + span)
        return 1;

    double start = unit((p.y - base) / span);
    /* Flat local slab. Limit path length as the sun approaches the horizon. */
    double rise = fmax(0.05, s->sky.sun.y);
    double step_m = (1 - start) * span / (rise * clouds.light_steps);
    double density_sum = 0;
    for (unsigned j = 0; j < clouds.light_steps; ++j) {
        double h = blend(start, 1, (j + 0.5) / clouds.light_steps);
        double height = base + h * span;
        double along = (height - p.y) / rise;
        zclouds_vec tiles = {
            (p.x + along * s->sky.sun.x - s->cloud_offset_x_m) / clouds.period,
            height / clouds.period,
            (p.z + along * s->sky.sun.z - s->cloud_offset_z_m) / clouds.period,
        };
        density_sum += zclouds_density(tiles, h, clouds.type, s->weather.cloud_cover,
                                      clouds.erosion, e->config.seed);
    }
    return exp(-density_sum * clouds.extinction * step_m);
}

static void point_light(const zwl_state *s, double shadow, zwl_point *p)
{
    p->cloud_transmission = shadow;
    for (unsigned k = 0; k < 3; ++k) {
        p->direct_sun.c[k] = shadow * s->clear_sun.c[k];
        p->reflection_tint.c[k] = 0.65 * s->sky_zenith.c[k] + 0.35 * s->sky_horizon.c[k]
                                  + 0.05 * fmax(0, s->sky.sun.y) * p->direct_sun.c[k];
    }
    p->ambient_intensity = luminance(p->reflection_tint);
}

bool zwl_query_point(const zwl_env *e, zw_vec position, zwl_point *out)
{
    if (!e || !e->ready || !out || !vector_limit(position, 1e8))
        return false;

    const zwl_state *s = &e->state;
    zwl_point p = {.epoch = s->epoch, .wetness = s->wetness, .snow = s->snow};
    if (!wind_at(s, e->config.seed, position, &p.wind_m_s, &p.gust_m_s))
        return false;
    point_light(s, cloud_shadow(e, position), &p);
    double extinction = s->fog_extinction * exp(-s->fog_height_falloff * fmax(0, position.y));
    p.fog = (zv_medium){.scattering = 0.92 * extinction, .absorption = 0.08 * extinction};
    p.fog.source = p.fog.scattering * p.ambient_intensity;
    if (!zv_step(p.fog, 1, &p.fog_unit_path))
        return false;
    *out = p;
    return true;
}

bool zwl_surface_response(const zwl_env *e, zsky_rgb dry_albedo, double dry_roughness,
                          double porosity, zwl_surface *out)
{
    if (!e || !e->ready || !out || !range(dry_roughness, 0, 1) || !range(porosity, 0, 1))
        return false;

    double wet = e->state.wetness, snow = e->state.snow;
    zwl_surface s = {.wetness = wet, .snow = snow};
    for (unsigned k = 0; k < 3; ++k) {
        if (!range(dry_albedo.c[k], 0, 1))
            return false;
        s.albedo.c[k] = blend(dry_albedo.c[k] * (1 - 0.55 * wet * porosity), 0.85, snow);
    }
    s.roughness = blend(dry_roughness * (1 - 0.65 * wet), 0.9, snow);
    s.grip = (1 - 0.35 * wet) * (1 - 0.6 * snow);
    *out = s;
    return true;
}
