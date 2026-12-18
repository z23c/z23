/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zwnd_internal.h"

#include <math.h>
#include <string.h>

float zwnd_clampf(float v, float lo, float hi)
{
    if (v < lo) return lo;
    if (v > hi) return hi;
    return v;
}

double zwnd_clampd(double v, double lo, double hi)
{
    if (v < lo) return lo;
    if (v > hi) return hi;
    return v;
}

float zwnd_cell_opacity(const zwnd_cell *c)
{
    float occ = c->snow * 0.92f + c->frost * 0.88f + c->slush * 0.48f;
    return zwnd_clampf(occ, 0.0f, 1.0f);
}

static bool in_range(double v, double lo, double hi)
{
    return isfinite(v) && v >= lo && v <= hi;
}

static bool wiper_spec_ok(const zwnd_wiper_spec *w)
{
    const double vals[] = {
        w->pivot_u, w->pivot_v, w->arm_len_m, w->blade_r0_m, w->blade_r1_m,
        w->park_angle_rad, w->sweep_min_rad, w->sweep_max_rad
    };
    for (size_t i = 0; i < sizeof vals / sizeof vals[0]; ++i)
        if (!isfinite(vals[i])) return false;
    if (w->arm_len_m <= 0.05 || w->blade_r0_m < 0.0) return false;
    if (w->blade_r1_m <= w->blade_r0_m || w->blade_r1_m > w->arm_len_m + 0.05) return false;
    if (w->sweep_min_rad < -ZWND_PI || w->sweep_max_rad > ZWND_PI) return false;
    if (w->sweep_min_rad >= w->sweep_max_rad) return false;
    return w->park_angle_rad >= w->sweep_min_rad && w->park_angle_rad <= w->sweep_max_rad;
}

static bool box_ok(double a0, double a1)
{
    return in_range(a0, 0.0, 1.0) && in_range(a1, 0.0, 1.0) && a0 < a1;
}

enum zcontract_err zwnd_validate_config(const zwnd_config *cfg)
{
    if (!cfg) return ZCONTRACT_INVALID_ARG;
    bool ok = in_range(cfg->width_m, 0.2, 20.0) && in_range(cfg->height_m, 0.1, 10.0);
    ok = ok && box_ok(cfg->driver_u0, cfg->driver_u1);
    ok = ok && box_ok(cfg->driver_v0, cfg->driver_v1);
    ok = ok && in_range(cfg->defrost_duct_u0, 0.0, 1.0);
    ok = ok && in_range(cfg->defrost_duct_u1, 0.0, 1.0);
    ok = ok && in_range(cfg->defrost_max_temp_c, 10.0, 85.0);
    ok = ok && in_range(cfg->heat_diffusion, 0.0, 2.0);
    ok = ok && in_range(cfg->heat_updraft, 0.0, 5.0);
    ok = ok && wiper_spec_ok(&cfg->wipers[ZWND_WIPER_L]);
    ok = ok && wiper_spec_ok(&cfg->wipers[ZWND_WIPER_R]);
    return ok ? ZCONTRACT_OK : ZCONTRACT_OUT_OF_RANGE;
}

static bool input_finite(const zwnd_input *in)
{
    const double vals[] = {
        in->snowfall_rate, in->ambient_temp_c, in->humidity,
        in->vehicle_speed_mps, in->crosswind_mps, in->defrost_level, in->cabin_temp_c
    };
    for (size_t i = 0; i < sizeof vals / sizeof vals[0]; ++i)
        if (!isfinite(vals[i])) return false;
    return true;
}

enum zcontract_err zwnd_validate_input(const zwnd_input *in)
{
    if (!in || !input_finite(in)) return ZCONTRACT_INVALID_ARG;
    bool ok = in_range(in->snowfall_rate, 0.0, 1.0);
    ok = ok && in_range(in->ambient_temp_c, -60.0, 50.0);
    ok = ok && in_range(in->humidity, 0.0, 1.0);
    ok = ok && in_range(in->vehicle_speed_mps, 0.0, 80.0);
    ok = ok && in_range(in->crosswind_mps, -50.0, 50.0);
    ok = ok && in_range(in->defrost_level, 0.0, 1.0);
    ok = ok && in_range(in->cabin_temp_c, -40.0, 50.0);
    ok = ok && (unsigned)in->wiper_mode <= (unsigned)ZWND_WIPER_HIGH;
    return ok ? ZCONTRACT_OK : ZCONTRACT_OUT_OF_RANGE;
}

enum zcontract_err zwnd_default_config(zwnd_config *out)
{
    zwnd_config c;
    if (!out) return ZCONTRACT_INVALID_ARG;
    memset(&c, 0, sizeof c);
    c.width_m = 2.0;
    c.height_m = 0.90;
    c.driver_u0 = 0.08;
    c.driver_u1 = 0.54;
    c.driver_v0 = 0.22;
    c.driver_v1 = 0.86;
    c.defrost_duct_u0 = 0.28;
    c.defrost_duct_u1 = 0.72;
    c.defrost_max_temp_c = 48.0;
    c.heat_diffusion = 0.42;
    c.heat_updraft = 0.85;

    c.wipers[ZWND_WIPER_L] = (zwnd_wiper_spec){
        .pivot_u = 0.46, .pivot_v = -0.02,
        .arm_len_m = 0.82, .blade_r0_m = 0.16, .blade_r1_m = 0.80,
        .park_angle_rad = 2.95, .sweep_min_rad = 1.22, .sweep_max_rad = 2.95
    };
    c.wipers[ZWND_WIPER_R] = (zwnd_wiper_spec){
        .pivot_u = 0.92, .pivot_v = -0.02,
        .arm_len_m = 0.82, .blade_r0_m = 0.16, .blade_r1_m = 0.80,
        .park_angle_rad = 2.95, .sweep_min_rad = 1.35, .sweep_max_rad = 2.95
    };
    *out = c;
    return ZCONTRACT_OK;
}

static void init_wiper_poses(zwnd_state *ws)
{
    for (int i = 0; i < ZWND_WIPER_COUNT; ++i) {
        const zwnd_wiper_spec *s = &ws->cfg.wipers[i];
        zwnd_wiper_pose *p = &ws->wipers[i];
        p->angle_rad = s->park_angle_rad;
        p->prev_angle_rad = s->park_angle_rad;
        p->angular_vel_rps = 0.0;
        p->pivot_u = s->pivot_u;
        p->pivot_v = s->pivot_v;
        p->tip_u = s->pivot_u + (s->arm_len_m * cos(s->park_angle_rad)) / ws->cfg.width_m;
        p->tip_v = s->pivot_v + (s->arm_len_m * sin(s->park_angle_rad)) / ws->cfg.height_m;
        p->direction = -1;
        p->parked = true;
    }
}

enum zcontract_err zwnd_init(zwnd_state *ws, zwnd_cell *cells,
                             uint32_t width, uint32_t height,
                             size_t cell_count, const zwnd_config *cfg)
{
    zwnd_config chosen;
    enum zcontract_err err;
    size_t needed;
    if (!ws || !cells) return ZCONTRACT_INVALID_ARG;
    if (width < ZWND_MIN_DIM || width > ZWND_MAX_DIM ||
        height < ZWND_MIN_DIM || height > ZWND_MAX_DIM)
        return ZCONTRACT_OUT_OF_RANGE;
    needed = (size_t)width * (size_t)height;
    if (cell_count < needed) return ZCONTRACT_CAPACITY;
    if (cfg) {
        err = zwnd_validate_config(cfg);
        if (err != ZCONTRACT_OK) return err;
        chosen = *cfg;
    } else {
        (void)zwnd_default_config(&chosen);
    }

    memset(ws, 0, sizeof *ws);
    ws->magic = ZWND_MAGIC;
    ws->width = width;
    ws->height = height;
    ws->cells = cells;
    ws->cfg = chosen;
    init_wiper_poses(ws);
    (void)zwnd_reset_glass(ws, 0.0f, 0.0f, 0.0f, -2.0f);
    return ZCONTRACT_OK;
}

static enum zcontract_err glass_vals_ok(float snow, float frost, float slush, float temp_c)
{
    if (!isfinite(snow) || !isfinite(frost) || !isfinite(slush) || !isfinite(temp_c))
        return ZCONTRACT_INVALID_ARG;
    bool ok = in_range(snow, 0.0, 1.0) && in_range(frost, 0.0, 1.0);
    ok = ok && in_range(slush, 0.0, 1.0) && in_range(temp_c, -60.0, 85.0);
    return ok ? ZCONTRACT_OK : ZCONTRACT_OUT_OF_RANGE;
}

enum zcontract_err zwnd_reset_glass(zwnd_state *ws, float snow, float frost,
                                    float slush, float temp_c)
{
    enum zcontract_err err;
    size_t n;
    if (!ws) return ZCONTRACT_INVALID_ARG;
    if (ws->magic != ZWND_MAGIC || !ws->cells) return ZCONTRACT_STALE_HANDLE;
    err = glass_vals_ok(snow, frost, slush, temp_c);
    if (err != ZCONTRACT_OK) return err;
    n = (size_t)ws->width * (size_t)ws->height;
    for (size_t i = 0; i < n; ++i) {
        ws->cells[i].snow = snow;
        ws->cells[i].frost = frost;
        ws->cells[i].slush = slush;
        ws->cells[i].temp_c = temp_c;
        ws->cells[i].temp_scratch = temp_c;
    }
    zwnd_update_metrics(ws);
    return ZCONTRACT_OK;
}

enum zcontract_err zwnd_step(zwnd_state *ws, const zwnd_input *in, double dt_s)
{
    enum zcontract_err err;
    if (!ws || !in) return ZCONTRACT_INVALID_ARG;
    if (ws->magic != ZWND_MAGIC || !ws->cells) return ZCONTRACT_STALE_HANDLE;
    if (!zcontract_si_finite_dt(dt_s) || dt_s > 0.25) return ZCONTRACT_OUT_OF_RANGE;
    err = zwnd_validate_input(in);
    if (err != ZCONTRACT_OK) return err;

    zwnd_step_defrost(ws, in, dt_s);
    zwnd_step_weather(ws, in, dt_s);
    zwnd_step_wipers(ws, in, dt_s);
    zwnd_update_metrics(ws);
    ws->step_count++;
    return ZCONTRACT_OK;
}

enum zcontract_err zwnd_get_metrics(const zwnd_state *ws, zwnd_metrics *out)
{
    if (!ws || !out) return ZCONTRACT_INVALID_ARG;
    if (ws->magic != ZWND_MAGIC) return ZCONTRACT_STALE_HANDLE;
    *out = ws->metrics;
    return ZCONTRACT_OK;
}

enum zcontract_err zwnd_get_wiper_pose(const zwnd_state *ws, zwnd_wiper_id id,
                                       zwnd_wiper_pose *out)
{
    if (!ws || !out) return ZCONTRACT_INVALID_ARG;
    if (ws->magic != ZWND_MAGIC) return ZCONTRACT_STALE_HANDLE;
    if ((unsigned)id >= (unsigned)ZWND_WIPER_COUNT) return ZCONTRACT_OUT_OF_RANGE;
    *out = ws->wipers[id];
    return ZCONTRACT_OK;
}

const char *zwnd_wiper_name(zwnd_wiper_id id)
{
    switch (id) {
    case ZWND_WIPER_L: return "Wiper_L";
    case ZWND_WIPER_R: return "Wiper_R";
    default: return "Unknown";
    }
}
