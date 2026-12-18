/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zwnd_internal.h"

#include <math.h>

static float snow_catch_factor(double u, double v, const zwnd_input *in)
{
    double speed_gain = 1.0 + 0.045 * in->vehicle_speed_mps;
    double wind_bias = 1.0 + 0.22 * zwnd_clampd(in->crosswind_mps / 15.0, -1.0, 1.0) * (u - 0.5);
    double vert_grad = 0.85 + 0.30 * v;
    return (float)(speed_gain * wind_bias * vert_grad);
}

static float edge_chill_factor(double u, double v)
{
    double du = (u < 0.5) ? u : (1.0 - u);
    double dv = (v < 0.5) ? v : (1.0 - v);
    double d = (du < dv) ? du : dv;
    double edge = zwnd_clampd(1.0 - d / 0.25, 0.0, 1.0);
    return (float)(1.0 + 0.55 * edge);
}

static void update_cell_weather(zwnd_cell *c, double u, double v,
                                const zwnd_input *in, double dt_s)
{
    float dt = (float)dt_s;
    float dep = (float)(in->snowfall_rate * 0.055) * snow_catch_factor(u, v, in) * dt;
    if (c->temp_c <= 0.5f) {
        c->snow = zwnd_clampf(c->snow + dep, 0.0f, 1.0f);
    } else {
        c->slush = zwnd_clampf(c->slush + dep * 0.75f, 0.0f, 1.0f);
    }

    if (c->temp_c < -0.5f) {
        float sub = zwnd_clampf((-c->temp_c - 0.5f) / 18.0f, 0.0f, 1.5f);
        float frost_rate = (float)(0.014 * in->humidity) * sub * edge_chill_factor(u, v);
        c->frost = zwnd_clampf(c->frost + frost_rate * dt, 0.0f, 1.0f);
        if (c->slush > 0.0f) {
            float refreeze = zwnd_clampf(c->slush, 0.0f, 0.06f * sub * dt);
            c->slush -= refreeze;
            c->frost = zwnd_clampf(c->frost + refreeze * 0.9f, 0.0f, 1.0f);
        }
    }

    if (c->temp_c > 0.5f) {
        float warm = zwnd_clampf((c->temp_c - 0.5f) / 15.0f, 0.0f, 2.0f);
        float melt_frost = zwnd_clampf(c->frost, 0.0f, 0.085f * warm * dt);
        float melt_snow = zwnd_clampf(c->snow, 0.0f, 0.070f * warm * dt);
        c->frost -= melt_frost;
        c->snow -= melt_snow;
        c->slush = zwnd_clampf(c->slush + (melt_frost + melt_snow) * 0.55f, 0.0f, 1.0f);
        float evap = (0.045f * warm + 0.015f) * dt;
        c->slush = zwnd_clampf(c->slush - evap, 0.0f, 1.0f);
    } else {
        c->slush = zwnd_clampf(c->slush - 0.008f * dt, 0.0f, 1.0f);
    }
}

void zwnd_step_weather(zwnd_state *ws, const zwnd_input *in, double dt_s)
{
    uint32_t w = ws->width;
    uint32_t h = ws->height;
    for (uint32_t y = 0; y < h; ++y) {
        double v = ((double)y + 0.5) / (double)h;
        for (uint32_t x = 0; x < w; ++x) {
            double u = ((double)x + 0.5) / (double)w;
            update_cell_weather(&ws->cells[y * w + x], u, v, in, dt_s);
        }
    }
}
