/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "coast_internal.h"

#include <math.h>

static const double gravity = 9.81;
static const double tau = 6.28318530717958647693;
static const double advance = 0.32;

static double saturate(double value)
{
    return fmin(1, fmax(0, value));
}

static double smooth(double lo, double hi, double value)
{
    double t = saturate((value - lo) / (hi - lo));
    return t * t * (3 - 2 * t);
}

static double cycles(double value, double interval)
{
    double cycle = fmod(value, interval) / interval;
    return cycle < 0 ? cycle + 1 : cycle;
}

static double wave_cycle(const zsh_coast *c, zsh_xz grid, zsh_xz dir,
                         double time_s, double period, double deep_speed)
{
    double wavelength = period * deep_speed;
    double phase = cycles(time_s, period);
    double cell = c->terrain.cell_size_m;
    double x = grid.x * cell * dir.x, z = grid.z * cell * dir.z;
    if (isfinite(wavelength) && wavelength > 0) {
        phase += cycles(x, wavelength) + cycles(z, wavelength);
    } else if (isinf(wavelength)) {
        phase += (x / deep_speed) / period + (z / deep_speed) / period;
    }
    return phase - floor(phase);
}

/* Solve y*tanh(y) = g*d/c0^2 for y=k*d between the shallow and deep limits. */
static double phase_speed(double depth, double deep_speed, double *group_ratio)
{
    double shallow = sqrt(gravity) * sqrt(depth);
    double ratio = shallow / deep_speed;
    *group_ratio = 1;
    if (ratio < 1e-6) return shallow;
    if (ratio >= 8) {
        *group_ratio = 0.5;
        return deep_speed;
    }
    double lo = 0, hi = ratio * (ratio + 1);
    for (unsigned i = 0; i < 48; ++i) {
        double mid = (lo + hi) * 0.5;
        if (mid * tanh(mid) < ratio * ratio) lo = mid;
        else hi = mid;
    }
    double y = (lo + hi) * 0.5;
    *group_ratio = 0.5 + y / sinh(2 * y);
    return deep_speed * tanh(y);
}

static double breaking_foam(zsh_sample *s, const zsh_wave *wave,
                           double deep_speed, double cycle)
{
    if (s->depth_m == 0) return 0;
    double group_ratio;
    s->phase_speed_m_s = phase_speed(s->depth_m, deep_speed, &group_ratio);
    double shoal = sqrt(deep_speed) / sqrt(s->phase_speed_m_s) * sqrt(0.5 / group_ratio);
    double limit = 0.78 * s->depth_m;
    double incident_limit = limit / shoal;
    s->breaking = wave->height_m > 0 && wave->height_m >= incident_limit;
    s->wave_height_m = s->breaking ? limit : wave->height_m * shoal;
    if (!s->breaking) return 0;
    double crest = fmax(0, cos(tau * (cycle - advance)));
    double strength = smooth(1, 1.32, wave->height_m / incident_limit);
    return strength * smooth(0, 0.45, s->depth_m) *
           (1 - smooth(10, 15, s->depth_m)) * (0.35 + 0.65 * crest * crest);
}

/* The receding front spends more of the cycle returning to mean sea level.
 * Recover last contact analytically so out-of-order queries have no history. */
static double wetness(double elevation, double peak, double cycle, double period)
{
    if (elevation >= peak) return 0;
    double threshold = saturate(elevation / peak);
    double angle = acos(1 - 2 * threshold) / (0.5 * tau);
    double arrival = advance * angle;
    double retreat = 1 - (1 - advance) * angle;
    double dry_fade = 1 - smooth(0.72, 1, threshold);
    double decay = period / 14;
    if (cycle < arrival) return dry_fade * exp(-(1 + cycle - retreat) * decay);
    if (cycle > retreat) return dry_fade * exp(-(cycle - retreat) * decay);
    double prior = exp(-(1 + arrival - retreat) * decay);
    return dry_fade * (prior + (1 - prior) * smooth(arrival, advance, cycle));
}

static void swash(zsh_sample *s, zsh_bed bed, double cell, const zsh_wave *wave,
                  double cycle, zsh_xz dir)
{
    double exposure = saturate(-dir.x * s->coast.nx - dir.z * s->coast.nz);
    double peak = exposure * fmin(1.8, 0.65 * wave->height_m);
    if (peak == 0) return;
    bool incoming = cycle < advance;
    double duration = incoming ? advance : 1 - advance;
    double progress = incoming ? cycle / duration : (1 - cycle) / duration;
    double angle = 0.5 * tau * progress;
    s->runup_m = peak * (0.5 - 0.5 * cos(angle));
    s->wet_sand_factor = wetness(bed.elevation, peak, cycle, wave->period_s);

    double front_gap = fabs(bed.elevation - s->runup_m);
    double shore = 1 - smooth(5, 16, fabs(s->coast.signed_dist_m));
    double lace = 0.45 * saturate(peak / 0.12) * shore *
                  (1 - smooth(0.025, 0.16, front_gap));
    s->foam_coverage += (1 - s->foam_coverage) * lace;

    double slope = fmin(2, fmax(0.035, hypot(bed.rise.x, bed.rise.z) / cell));
    double wet_front = (1 - smooth(0.06, 0.35, front_gap)) * shore;
    double vertical = 0.25 * tau * peak * sin(angle) / duration;
    double speed = fmin(12, (vertical / slope) / wave->period_s) * wet_front;
    if (!incoming) speed = -speed;
    s->swash_velocity_xz = (zsh_xz){speed * s->coast.nx, speed * s->coast.nz};
}

static void optics(zsh_sample *s, double elevation)
{
    const double absorb[] = {1.50, 0.36, 0.26};
    const double sand[] = {0.62, 0.54, 0.36};
    const double deep[] = {0.018, 0.15, 0.32};
    double dry_bed = smooth(0, 0.12, elevation) * (1 - s->wet_sand_factor);
    for (size_t i = 0; i < 3; ++i) {
        double t = exp(-absorb[i] * s->depth_m);
        double bed = sand[i] * (0.62 + 0.38 * dry_bed);
        s->transmittance_rgb[i] = t;
        s->color_rgb[i] = deep[i] * (1 - t) + bed * t;
    }
}

static bool wave_valid(const zsh_wave *w)
{
    return isfinite(w->height_m) && w->height_m >= 0 &&
           isfinite(w->period_s) && w->period_s > 0 &&
           isfinite(w->offshore.x) && isfinite(w->offshore.z) &&
           (w->offshore.x != 0 || w->offshore.z != 0);
}

static bool in_bounds(const zsh_terrain *t, double x, double z)
{
    return x >= t->origin_m.x && x <= t->origin_m.x + (double)(t->width - 1) * t->cell_size_m &&
           z >= t->origin_m.z && z <= t->origin_m.z + (double)(t->height - 1) * t->cell_size_m;
}

static double grid_coord(double value, double origin, double cell, size_t last)
{
    double span = (double)last * cell;
    if (value == origin + span) return (double)last;
    return fmin((double)last, (value - origin) / cell);
}

enum zcontract_err zsh_eval_point(const zsh_coast *c, double x, double z,
                                 double time_s, const zsh_wave *wave, zsh_sample *out)
{
    if (!c || !out || !wave || !c->contour_index || !c->terrain.heights_m)
        return ZCONTRACT_INVALID_ARG;
    if (!isfinite(x) || !isfinite(z) || !isfinite(time_s) || !wave_valid(wave))
        return ZCONTRACT_INVALID_ARG;
    const zsh_terrain *t = &c->terrain;
    if (!in_bounds(t, x, z)) return ZCONTRACT_OUT_OF_RANGE;
    zsh_xz grid = {grid_coord(x, t->origin_m.x, t->cell_size_m, t->width - 1),
                   grid_coord(z, t->origin_m.z, t->cell_size_m, t->height - 1)};
    double scale = fmax(fabs(wave->offshore.x), fabs(wave->offshore.z));
    zsh_xz dir = {wave->offshore.x / scale, wave->offshore.z / scale};
    double len = hypot(dir.x, dir.z);
    dir = (zsh_xz){dir.x / len, dir.z / len};
    double deep_speed = (gravity / tau) * wave->period_s;
    if (!isfinite(deep_speed)) return ZCONTRACT_OUT_OF_RANGE;

    zsh_bed bed = zsh_bed_at(t, grid);
    zsh_sample s = {.bed_y_m = t->sea_level_m + bed.elevation,
                    .depth_m = fmax(0, -bed.elevation)};
    s.coast = zsh_distance_at(c, grid, bed, hypot((double)t->width, (double)t->height));
    double cycle = wave_cycle(c, grid, dir, time_s, wave->period_s, deep_speed);
    s.foam_coverage = breaking_foam(&s, wave, deep_speed, cycle);
    swash(&s, bed, t->cell_size_m, wave, cycle, dir);
    optics(&s, bed.elevation);
    *out = s;
    return ZCONTRACT_OK;
}
