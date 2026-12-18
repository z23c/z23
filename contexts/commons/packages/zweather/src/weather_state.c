// SPDX-License-Identifier: Apache-2.0
#include "zwx_internal.h"

static const zwx_conditions profiles[] = {
    [ZWX_CLEAR]         = {0.02, 0, 0, 0, 1020},
    [ZWX_PARTLY_CLOUDY] = {0.40, 0, 0, 0, 1016},
    [ZWX_OVERCAST]      = {0.95, 0, 0, 0.05, 1008},
    [ZWX_LIGHT_RAIN]    = {0.85, 2, 0, 0.12, 1005},
    [ZWX_THUNDERSTORM]  = {1, 42, 0, 0.25, 988},
    [ZWX_FOG]           = {0.7, 0, 0, 0.95, 1014},
    [ZWX_SNOWFALL]      = {1, 0, 4, 0.3, 1000}
};

static bool regime_ok(zwx_regime r)
{
    return (unsigned)r < sizeof profiles / sizeof *profiles;
}

bool zwx_init(zwx_weather *w, zwx_regime regime, uint32_t seed)
{
    if (!w || !regime_ok(regime))
        return false;
    *w = (zwx_weather){
        .from = profiles[regime], .current = profiles[regime], .target = regime,
        .next_flash_s = regime == ZWX_THUNDERSTORM ? 1 : -1,
        .pending_thunder_s = -1, .flash_s = -1, .thunder_s = -1, .seed = seed
    };
    return true;
}

static bool valid_state(const zwx_weather *w)
{
    return w && regime_ok(w->target) && zwx_valid(&w->from) && zwx_valid(&w->current)
        && zwx_range(w->clock_s, 0, 1e12) && zwx_range(w->duration_s, 0, 1e9)
        && zwx_range(w->elapsed_s, 0, w->duration_s)
        && (w->next_flash_s == -1 || zwx_range(w->next_flash_s, w->clock_s, 2e12))
        && (w->pending_thunder_s == -1 ||
            zwx_range(w->pending_thunder_s, w->clock_s, 2e12));
}

bool zwx_transition(zwx_weather *w, zwx_regime target, double duration_s)
{
    if (!valid_state(w) || !regime_ok(target) || !zwx_range(duration_s, 0, 1e9)
        || w->elapsed_s < w->duration_s)
        return false;
    w->from = w->current;
    w->target = target;
    w->elapsed_s = 0;
    w->duration_s = duration_s;
    if (duration_s == 0)
        w->current = profiles[target];
    w->next_flash_s = -1;
    if (target == ZWX_THUNDERSTORM)
        w->next_flash_s = fmax(w->clock_s + duration_s, w->pending_thunder_s) + 1;
    return true;
}

static double mix(double a, double b, double t)
{
    return a + (b - a) * t;
}

static void blend(zwx_weather *w, double dt)
{
    w->elapsed_s = fmin(w->duration_s, w->elapsed_s + dt);
    zwx_conditions a = w->from, b = profiles[w->target];
    if (w->elapsed_s == w->duration_s) {
        w->current = b;
        return;
    }
    double t = zwx_smooth(w->elapsed_s / w->duration_s);
    w->current = (zwx_conditions){
        mix(a.cloud_cover, b.cloud_cover, t),
        mix(a.rain_rate_mm_h, b.rain_rate_mm_h, t),
        mix(a.snow_rate_mm_h, b.snow_rate_mm_h, t),
        mix(a.fog_density, b.fog_density, t),
        mix(a.barometric_hpa, b.barometric_hpa, t)
    };
}

static void events(zwx_weather *w)
{
    w->flashes = w->thunders = 0;
    // Maximum flight time is under 27 s. Flashes are at least 30 s apart.
    for (;;) {
        if (w->pending_thunder_s >= 0 && w->pending_thunder_s <= w->clock_s) {
            w->thunder_s = w->pending_thunder_s;
            w->pending_thunder_s = -1;
            ++w->thunders;
        }
        if (w->next_flash_s < 0 || w->next_flash_s > w->clock_s)
            break;
        w->seed = 1664525u * w->seed + 1013904223u;
        w->distance_m = 300 + w->seed % 8701;
        w->flash_s = w->next_flash_s;
        w->pending_thunder_s = w->flash_s + w->distance_m / 343.0;
        w->next_flash_s += 30 + (w->seed >> 16) % 31;
        ++w->flashes;
    }
}

bool zwx_step(zwx_weather *w, double dt_s)
{
    if (!valid_state(w) || !zwx_range(dt_s, 0, 86400) || w->clock_s + dt_s > 1e12)
        return false;
    blend(w, dt_s);
    w->clock_s += dt_s;
    events(w);
    return true;
}
