/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zwnd_internal.h"

#include <math.h>

static double mode_omega(zwnd_wiper_mode mode)
{
    switch (mode) {
    case ZWND_WIPER_INTERMITTENT: return 2.2;
    case ZWND_WIPER_LOW: return 2.6;
    case ZWND_WIPER_HIGH: return 4.2;
    default: return 2.0;
    }
}

static bool should_sweep(zwnd_state *ws, const zwnd_input *in, double dt_s)
{
    if (in->mist_trigger) ws->mist_active = true;
    if (in->wiper_mode == ZWND_WIPER_LOW || in->wiper_mode == ZWND_WIPER_HIGH) {
        ws->intermittent_timer_s = 0.0;
        return true;
    }
    if (ws->mist_active) return true;
    if (in->wiper_mode == ZWND_WIPER_INTERMITTENT) {
        if (!ws->wipers[0].parked) return true;
        ws->intermittent_timer_s += dt_s;
        if (ws->intermittent_timer_s >= 2.5) {
            ws->intermittent_timer_s = 0.0;
            return true;
        }
    }
    return false;
}

static void update_wiper_tip(const zwnd_config *cfg, const zwnd_wiper_spec *s,
                             zwnd_wiper_pose *p)
{
    p->tip_u = s->pivot_u + (s->arm_len_m * cos(p->angle_rad)) / cfg->width_m;
    p->tip_v = s->pivot_v + (s->arm_len_m * sin(p->angle_rad)) / cfg->height_m;
}

static void advance_one_wiper(const zwnd_config *cfg, const zwnd_wiper_spec *s,
                              zwnd_wiper_pose *p, bool active, double omega,
                              double dt_s, bool *finished_cycle)
{
    p->prev_angle_rad = p->angle_rad;
    if (!active && p->parked) {
        p->angular_vel_rps = 0.0;
        return;
    }
    p->parked = false;
    double step = omega * dt_s * (double)p->direction;
    double next = p->angle_rad + step;
    if (next <= s->sweep_min_rad) {
        next = s->sweep_min_rad;
        p->direction = 1;
    } else if (next >= s->sweep_max_rad) {
        next = s->sweep_max_rad;
        p->direction = -1;
        *finished_cycle = true;
        if (!active) p->parked = true;
    }
    p->angular_vel_rps = (next - p->prev_angle_rad) / dt_s;
    p->angle_rad = next;
    update_wiper_tip(cfg, s, p);
}

static void clear_cell_by_blade(zwnd_cell *c, double r, const zwnd_wiper_spec *s)
{
    float frost_drag = zwnd_clampf(1.0f - c->frost * 0.72f, 0.20f, 1.0f);
    float outer_band = (r > s->blade_r1_m - 0.05) ? 0.30f : 0.0f;
    float removed_snow = c->snow * 0.92f * frost_drag;
    c->snow = zwnd_clampf(c->snow - removed_snow, 0.0f, 1.0f);
    c->slush = zwnd_clampf(c->slush * (0.12f + outer_band) + removed_snow * outer_band * 0.35f,
                           0.0f, 1.0f);
    if (c->temp_c > -1.0f)
        c->frost = zwnd_clampf(c->frost * 0.72f, 0.0f, 1.0f);
}

static void apply_wiper_sweep(zwnd_state *ws, int idx)
{
    const zwnd_config *cfg = &ws->cfg;
    const zwnd_wiper_spec *s = &cfg->wipers[idx];
    const zwnd_wiper_pose *p = &ws->wipers[idx];
    double a0 = p->prev_angle_rad;
    double a1 = p->angle_rad;
    if (fabs(a1 - a0) < 1e-6) return;
    if (a0 > a1) {
        double tmp = a0;
        a0 = a1;
        a1 = tmp;
    }
    double px = s->pivot_u * cfg->width_m;
    double py = s->pivot_v * cfg->height_m;

    for (uint32_t y = 0; y < ws->height; ++y) {
        double cy = (((double)y + 0.5) / (double)ws->height) * cfg->height_m - py;
        for (uint32_t x = 0; x < ws->width; ++x) {
            double cx = (((double)x + 0.5) / (double)ws->width) * cfg->width_m - px;
            double r = sqrt(cx * cx + cy * cy);
            if (r < s->blade_r0_m || r > s->blade_r1_m) continue;
            double ang = atan2(cy, cx);
            if (ang >= a0 - 0.03 && ang <= a1 + 0.03)
                clear_cell_by_blade(&ws->cells[y * ws->width + x], r, s);
        }
    }
}

static double map_slave_angle(const zwnd_wiper_spec *s0, const zwnd_wiper_spec *si,
                              double angle0)
{
    double span0 = s0->sweep_max_rad - s0->sweep_min_rad;
    double phase = zwnd_clampd((angle0 - s0->sweep_min_rad) / span0, 0.0, 1.0);
    if (phase <= 0.0) return si->sweep_min_rad;
    if (phase >= 1.0) return si->sweep_max_rad;
    return si->sweep_min_rad + phase * (si->sweep_max_rad - si->sweep_min_rad);
}

static void sync_slave_wiper(const zwnd_config *cfg, const zwnd_wiper_spec *s0,
                             const zwnd_wiper_pose *p0, const zwnd_wiper_spec *si,
                             zwnd_wiper_pose *pi, double dt_s)
{
    pi->prev_angle_rad = pi->angle_rad;
    pi->direction = p0->direction;
    pi->parked = p0->parked;
    if (p0->parked && p0->angular_vel_rps == 0.0) {
        pi->angular_vel_rps = 0.0;
        return;
    }
    double next = map_slave_angle(s0, si, p0->angle_rad);
    pi->angular_vel_rps = (next - pi->prev_angle_rad) / dt_s;
    pi->angle_rad = next;
    update_wiper_tip(cfg, si, pi);
}

void zwnd_step_wipers(zwnd_state *ws, const zwnd_input *in, double dt_s)
{
    bool active = should_sweep(ws, in, dt_s);
    double omega = mode_omega(in->wiper_mode);
    bool finished = false;

    advance_one_wiper(&ws->cfg, &ws->cfg.wipers[0], &ws->wipers[0],
                      active, omega, dt_s, &finished);
    if (finished && ws->mist_active) {
        ws->mist_active = false;
        if (in->wiper_mode == ZWND_WIPER_OFF)
            ws->wipers[0].parked = true;
    }
    if (finished && in->wiper_mode == ZWND_WIPER_INTERMITTENT)
        ws->wipers[0].parked = true;

    apply_wiper_sweep(ws, 0);
    for (int i = 1; i < ZWND_WIPER_COUNT; ++i) {
        sync_slave_wiper(&ws->cfg, &ws->cfg.wipers[0], &ws->wipers[0],
                         &ws->cfg.wipers[i], &ws->wipers[i], dt_s);
        apply_wiper_sweep(ws, i);
    }
}
