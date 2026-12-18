/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zwnd_internal.h"

#include <math.h>

static float duct_profile(const zwnd_config *cfg, double u)
{
    double d0 = (u - cfg->defrost_duct_u0) / 0.16;
    double d1 = (u - cfg->defrost_duct_u1) / 0.16;
    double p0 = exp(-d0 * d0);
    double p1 = exp(-d1 * d1);
    return (float)zwnd_clampd(p0 + p1, 0.0, 1.0);
}

static float neighbor_temp(const zwnd_state *ws, int x, int y)
{
    int cx = (x < 0) ? 0 : ((x >= (int)ws->width) ? (int)ws->width - 1 : x);
    int cy = (y < 0) ? 0 : ((y >= (int)ws->height) ? (int)ws->height - 1 : y);
    return ws->cells[(size_t)cy * ws->width + (size_t)cx].temp_c;
}

static float solve_cell_temp(const zwnd_state *ws, const zwnd_input *in,
                             int x, int y, double dt_s)
{
    const zwnd_config *cfg = &ws->cfg;
    double u = ((double)x + 0.5) / (double)ws->width;
    double v = ((double)y + 0.5) / (double)ws->height;
    float t_c = neighbor_temp(ws, x, y);
    float t_l = neighbor_temp(ws, x - 1, y);
    float t_r = neighbor_temp(ws, x + 1, y);
    float t_d = neighbor_temp(ws, x, y - 1);
    float t_u = neighbor_temp(ws, x, y + 1);

    float lap = (t_l + t_r + t_d + t_u - 4.0f * t_c);
    double diff_d = zwnd_clampd(cfg->heat_diffusion * dt_s * 4.0, 0.0, 0.22);
    double adv_d = zwnd_clampd(cfg->heat_updraft * in->defrost_level * dt_s * 3.0,
                               0.0, 0.35);
    double cfl = 4.0 * diff_d + adv_d;
    if (cfl > 0.9) {
        double scale = 0.9 / cfl;
        diff_d *= scale;
        adv_d *= scale;
    }
    float diff_k = (float)diff_d;
    float adv_k = (float)adv_d;
    float next_t = t_c + diff_k * lap + adv_k * (t_d - t_c);

    float wind_cool = zwnd_clampf((float)((0.09 + 0.008 * in->vehicle_speed_mps) * dt_s),
                                  0.0f, 0.5f);
    float cab_warm = zwnd_clampf((float)(0.04 * dt_s), 0.0f, 0.5f);
    next_t += wind_cool * ((float)in->ambient_temp_c - next_t);
    next_t += cab_warm * ((float)in->cabin_temp_c - next_t);

    if (in->defrost_level > 0.0) {
        float plume = duct_profile(cfg, u) * (float)exp(-v * 2.6);
        float target_t = (float)(in->cabin_temp_c +
                                 (cfg->defrost_max_temp_c - in->cabin_temp_c) *
                                 in->defrost_level);
        float inj = (float)(0.55 * in->defrost_level * dt_s) * plume;
        next_t += zwnd_clampf(inj, 0.0f, 0.5f) * (target_t - next_t);
    }
    return zwnd_clampf(next_t, -60.0f, 85.0f);
}

static void defrost_substep(zwnd_state *ws, const zwnd_input *in, double dt_s)
{
    uint32_t w = ws->width;
    uint32_t h = ws->height;
    for (uint32_t y = 0; y < h; ++y) {
        for (uint32_t x = 0; x < w; ++x) {
            ws->cells[y * w + x].temp_scratch =
                solve_cell_temp(ws, in, (int)x, (int)y, dt_s);
        }
    }
    for (size_t i = 0; i < (size_t)w * (size_t)h; ++i)
        ws->cells[i].temp_c = ws->cells[i].temp_scratch;
}

void zwnd_step_defrost(zwnd_state *ws, const zwnd_input *in, double dt_s)
{
    double raw_diff = ws->cfg.heat_diffusion * dt_s * 4.0;
    double raw_adv = ws->cfg.heat_updraft * in->defrost_level * dt_s * 3.0;
    double cfl = 4.0 * raw_diff + raw_adv;
    int substeps = 1;
    if (cfl > 0.9) {
        substeps = (int)ceil(cfl / 0.9);
        if (substeps > 16) substeps = 16;
    }
    double sub_dt = dt_s / (double)substeps;
    for (int s = 0; s < substeps; ++s)
        defrost_substep(ws, in, sub_dt);
}
