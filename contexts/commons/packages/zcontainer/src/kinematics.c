/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zcontainer_internal.h"

#include <float.h>
#include <math.h>

/* Move from toward to by at most step, never passing it. */
static double approach(double from, double to, double step)
{
    if (from < to) {
        from += step;
        return (from > to) ? to : from;
    }
    from -= step;
    return (from < to) ? to : from;
}

/* Spoilage scales linearly with temperature above the freezing point. */
static double spoil_factor(double temp_c)
{
    double span = ZCTR_REFERENCE_C - ZCTR_FREEZE_C;
    double factor = (temp_c - ZCTR_FREEZE_C) / span;
    return (factor > 0.0) ? factor : 0.0;
}

/* Opposite finite extremes can have an infinite difference. */
static double blend_temperature(double from, double to, double fraction)
{
    if (fraction == 1.0) return to;
    double difference = to - from;
    if (zctr_finite(difference)) return from + difference * fraction;
    return from * (1.0 - fraction) + to * fraction;
}

/* A refrigerator holds its setpoint when shut and takes the ambient
 * temperature as it opens; every other kind follows the ambient. */
static double goal_temperature(const zctr_container *c, double ambient_c)
{
    double base = (c->kind == ZCTR_FRIDGE) ? c->setpoint_c : ambient_c;
    return blend_temperature(base, ambient_c, c->open_u);
}

static void step_temperature(zctr_container *c, double ambient_c, double dt)
{
    double goal = goal_temperature(c, ambient_c);
    double rate = dt * ZCTR_THERMAL_RATE;
    if (rate > 1.0) rate = 1.0;
    c->temp_c = blend_temperature(c->temp_c, goal, rate);
}

/* Scale the factors separately when their intermediate product is out of
 * normal range. A tiny rate can offset a large temperature or time step. */
static double spoil_loss(double rate, double factor, double dt, double exposure)
{
    if (exposure >= DBL_MIN && zctr_finite(exposure)) return rate * exposure;
    int f_exp, dt_exp, rate_exp;
    double f = frexp(factor, &f_exp);
    double t = frexp(dt, &dt_exp);
    double r = frexp(rate, &rate_exp);
    return scalbn(r * (f * t), f_exp + dt_exp + rate_exp);
}

static void step_freshness(const zctr_registry *reg, zctr_container *c, double dt)
{
    double factor = spoil_factor(c->temp_c);
    if (factor == 0.0) return;
    double exposure = factor * dt;
    for (size_t i = 0; i < ZCTR_SLOTS; ++i) {
        const zinv_slot *slot = &c->bag.slots[i];
        if (slot->qty == 0) continue;
        const zctr_item_type *type = zctr_type(reg, slot->item_id);
        if (type == NULL || type->spoil_per_s == 0.0) continue;
        c->fresh[i] -= spoil_loss(type->spoil_per_s, factor, dt, exposure);
        if (c->fresh[i] < 0.0) c->fresh[i] = 0.0;
    }
}

static void step_container(const zctr_registry *reg, zctr_container *c, double dt)
{
    const struct zctr_kinematics *profile = zctr_profile(c->kind);
    c->open_u = approach(c->open_u, c->target_u, profile->open_rate * dt);
    step_temperature(c, reg->ambient_c, dt);
    step_freshness(reg, c, dt);
}

enum zcontract_err zctr_step(zctr_registry *reg, double dt)
{
    enum zcontract_err err = zctr_gate(reg);
    if (err != ZCONTRACT_OK) return err;
    if (!zcontract_si_finite_dt(dt)) return ZCONTRACT_INVALID_ARG;
    for (size_t i = 0; i < ZCTR_LIMIT; ++i) {
        zctr_container *c = &reg->containers[i];
        if (c->in_use) step_container(reg, c, dt);
    }
    return ZCONTRACT_OK;
}

enum zcontract_err zctr_step_one(zctr_registry *reg, zcontract_handle handle, double dt)
{
    zctr_container *c = NULL;
    enum zcontract_err err = zctr_resolve(reg, handle, &c);
    if (err != ZCONTRACT_OK) return err;
    if (!zcontract_si_finite_dt(dt)) return ZCONTRACT_INVALID_ARG;
    step_container(reg, c, dt);
    return ZCONTRACT_OK;
}
