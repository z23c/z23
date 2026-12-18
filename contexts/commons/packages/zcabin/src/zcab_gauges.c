/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zcab_internal.h"

#include <math.h>

static bool switch_bit_valid(uint32_t bit)
{
    if (bit == 0u || (bit & ~ZCAB_SW_MASK) != 0u) return false;
    return (bit & (bit - 1u)) == 0u;
}

static void sync_switch_invariants(zcab_state *cab)
{
    if ((cab->gauges.switches & ZCAB_SW_HEADLIGHTS) == 0u)
        cab->gauges.switches &= ~ZCAB_SW_HIGH_BEAM;
    if ((cab->gauges.switches & ZCAB_SW_WIPERS) == 0u)
        cab->gauges.wiper_mode = ZCAB_WIPER_OFF;
    else if (cab->gauges.wiper_mode == ZCAB_WIPER_OFF)
        cab->gauges.wiper_mode = ZCAB_WIPER_LOW;
    if ((cab->gauges.switches & ZCAB_SW_DEFROST) == 0u)
        cab->gauges.defrost_level = 0.0;
    else if (cab->gauges.defrost_level <= 0.0)
        cab->gauges.defrost_level = 0.75;
}

enum zcontract_err zcab_set_switch(zcab_state *cab, uint32_t switch_bit, bool on)
{
    if (!cab) return ZCONTRACT_INVALID_ARG;
    if (cab->magic != ZCAB_MAGIC) return ZCONTRACT_STALE_HANDLE;
    if (!switch_bit_valid(switch_bit)) return ZCONTRACT_OUT_OF_RANGE;
    if (on)
        cab->gauges.switches |= switch_bit;
    else
        cab->gauges.switches &= ~switch_bit;
    if (switch_bit == ZCAB_SW_HIGH_BEAM && on)
        cab->gauges.switches |= ZCAB_SW_HEADLIGHTS;
    sync_switch_invariants(cab);
    return ZCONTRACT_OK;
}

enum zcontract_err zcab_toggle_switch(zcab_state *cab, uint32_t switch_bit)
{
    if (!cab) return ZCONTRACT_INVALID_ARG;
    if (cab->magic != ZCAB_MAGIC) return ZCONTRACT_STALE_HANDLE;
    if (!switch_bit_valid(switch_bit)) return ZCONTRACT_OUT_OF_RANGE;
    return zcab_set_switch(cab, switch_bit, (cab->gauges.switches & switch_bit) == 0u);
}

enum zcontract_err zcab_set_wiper_mode(zcab_state *cab, zcab_wiper_mode mode)
{
    if (!cab) return ZCONTRACT_INVALID_ARG;
    if (cab->magic != ZCAB_MAGIC) return ZCONTRACT_STALE_HANDLE;
    if ((unsigned)mode > (unsigned)ZCAB_WIPER_HIGH) return ZCONTRACT_OUT_OF_RANGE;
    cab->gauges.wiper_mode = mode;
    if (mode == ZCAB_WIPER_OFF)
        cab->gauges.switches &= ~ZCAB_SW_WIPERS;
    else
        cab->gauges.switches |= ZCAB_SW_WIPERS;
    return ZCONTRACT_OK;
}

enum zcontract_err zcab_set_defrost_level(zcab_state *cab, double level)
{
    if (!cab || !isfinite(level)) return ZCONTRACT_INVALID_ARG;
    if (cab->magic != ZCAB_MAGIC) return ZCONTRACT_STALE_HANDLE;
    if (level < 0.0 || level > 1.0) return ZCONTRACT_OUT_OF_RANGE;
    cab->gauges.defrost_level = level;
    if (level <= 0.0)
        cab->gauges.switches &= ~ZCAB_SW_DEFROST;
    else
        cab->gauges.switches |= ZCAB_SW_DEFROST;
    return ZCONTRACT_OK;
}

static double target_hydraulic_psi(const zcab_config *cfg, const zcab_input *in)
{
    double rpm_factor = zcab_clamp(in->engine_rpm / 1400.0, 0.0, 1.0);
    double base_psi = 650.0 + 1350.0 * rpm_factor;
    double load_psi = 900.0 * in->hydraulic_demand * rpm_factor;
    if (in->engine_rpm < 250.0) return 0.0;
    return zcab_clamp(base_psi + load_psi, 0.0, cfg->hydraulic_max_psi);
}

static void step_beacon(zcab_gauges *g, double dt_s)
{
    if ((g->switches & ZCAB_SW_AMBER_BEACON) == 0u) {
        g->beacon_phase = 0.0;
        g->beacon_intensity = 0.0;
        return;
    }
    g->beacon_phase = fmod(g->beacon_phase + dt_s * 1.85, 1.0);
    double s = 0.5 - 0.5 * cos(g->beacon_phase * 2.0 * ZCAB_PI);
    g->beacon_intensity = s * s;
}

static uint32_t compute_lamps(const zcab_config *cfg, const zcab_gauges *g,
                              const zcab_input *in)
{
    uint32_t lamps = 0u;
    if (g->hydraulic_psi < cfg->hydraulic_low_psi) lamps |= ZCAB_LAMP_LOW_HYDRAULIC;
    if (g->salt_frac < 0.15) lamps |= ZCAB_LAMP_LOW_SALT;
    if (g->tach_rpm >= cfg->tach_redline_rpm) lamps |= ZCAB_LAMP_ENGINE_REDLINE;
    if ((g->switches & ZCAB_SW_HIGH_BEAM) != 0u) lamps |= ZCAB_LAMP_HIGH_BEAM_IND;
    if (g->beacon_intensity > 0.55) lamps |= ZCAB_LAMP_BEACON_FLASH;
    if (in->blade_float != 0) lamps |= ZCAB_LAMP_BLADE_FLOAT;
    if (g->blade_height_m <= 0.06) lamps |= ZCAB_LAMP_BLADE_DOWN;
    return lamps;
}

void zcab_step_gauges(zcab_state *cab, const zcab_input *in, double dt_s)
{
    const zcab_config *c = &cab->cfg;
    zcab_gauges *g = &cab->gauges;
    double a_fast = zcab_exp_alpha(dt_s, 0.06);
    double a_med = zcab_exp_alpha(dt_s, 0.12);
    double a_slow = zcab_exp_alpha(dt_s, 0.20);

    double wheel_tgt = in->steer_norm * c->steer_max_wheel_rad;
    g->steering_wheel_rad += (wheel_tgt - g->steering_wheel_rad) * a_fast;

    g->speed_mps += (in->speed_mps - g->speed_mps) * a_med;
    g->speed_mph = g->speed_mps * 2.2369362920544;
    g->speed_needle = zcab_clamp(g->speed_mps / c->speed_max_mps, 0.0, 1.0);

    g->tach_rpm += (in->engine_rpm - g->tach_rpm) * a_fast;
    g->tach_needle = zcab_clamp(g->tach_rpm / c->tach_max_rpm, 0.0, 1.0);

    double psi_tgt = target_hydraulic_psi(c, in);
    g->hydraulic_psi += (psi_tgt - g->hydraulic_psi) * a_med;
    g->hydraulic_needle = zcab_clamp(g->hydraulic_psi / c->hydraulic_max_psi, 0.0, 1.0);

    double bh_tgt = zcab_clamp(in->blade_height_m, 0.0, c->blade_max_height_m);
    double ba_tgt = zcab_clamp(in->blade_angle_rad, -c->blade_max_angle_rad,
                               c->blade_max_angle_rad);
    g->blade_height_m += (bh_tgt - g->blade_height_m) * a_med;
    g->blade_height_needle = zcab_clamp(g->blade_height_m / c->blade_max_height_m, 0.0, 1.0);
    g->blade_angle_rad += (ba_tgt - g->blade_angle_rad) * a_med;
    g->blade_angle_needle = zcab_clamp(g->blade_angle_rad / c->blade_max_angle_rad, -1.0, 1.0);

    double salt_tgt = zcab_clamp(in->salt_kg, 0.0, c->hopper_capacity_kg);
    g->salt_kg += (salt_tgt - g->salt_kg) * a_slow;
    g->salt_frac = zcab_clamp(g->salt_kg / c->hopper_capacity_kg, 0.0, 1.0);

    step_beacon(g, dt_s);
    g->lamps = compute_lamps(c, g, in);
}
