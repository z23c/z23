/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zflightcontrol/zflightcontrol.h"

#include <math.h>

#define DEG (3.14159265358979323846 / 180.0)
#define PI (180.0 * DEG)

static const struct zfc_surfaces travel = {
    25 * DEG, 30 * DEG, 28 * DEG, 40 * DEG, 55 * DEG, 8 * DEG
};
static const struct zfc_surfaces rate = {
    60 * DEG, 45 * DEG, 50 * DEG, 8 * DEG, 45 * DEG, 3 * DEG
};

static bool within(double value, double low, double high)
{
    return value >= low && value <= high;
}

static bool positive(double value)
{
    return isfinite(value) && value > 0.0;
}

static bool valid_config(const struct zfc_config *c)
{
    return (c->category == ZFC_CIVIL || c->category == ZFC_AEROBATIC)
        && within(c->alpha_max_rad, 4 * DEG, 90 * DEG)
        && positive(c->reference_q_pa)
        && positive(c->wing_area_m2) && positive(c->span_m) && positive(c->chord_m)
        && positive(c->roll_coefficient) && positive(c->pitch_coefficient)
        && positive(c->yaw_coefficient);
}

enum zcontract_err zfc_config_from_aircraft(const struct zair_params *aircraft,
                                           enum zfc_category category,
                                           struct zfc_config *out)
{
    if (!aircraft || !out)
        return ZCONTRACT_INVALID_ARG;

    const struct zfc_config config = {
        .category = category,
        .alpha_max_rad = aircraft->alpha_stall_rad,
        .reference_q_pa = 2500.0,
        .wing_area_m2 = aircraft->wing_area_m2,
        .span_m = aircraft->wing_span_m,
        .chord_m = aircraft->mean_chord_m,
        .roll_coefficient = aircraft->cl_da,
        .pitch_coefficient = -aircraft->cm_de,
        .yaw_coefficient = -aircraft->cn_dr
    };
    if (!valid_config(&config))
        return ZCONTRACT_OUT_OF_RANGE;
    *out = config;
    return ZCONTRACT_OK;
}

static bool all_finite(const double *values, size_t count)
{
    for (size_t i = 0; i < count; ++i) {
        if (!isfinite(values[i]))
            return false;
    }
    return true;
}

static bool valid_sample(const struct zfc_sample *s)
{
    const double values[] = {
        s->airspeed_mps, s->density_kgm3, s->alpha_rad, s->beta_rad,
        s->bank_rad, s->pitch_rad, s->heading_rad,
        s->roll_rate_rad_s, s->pitch_rate_rad_s, s->yaw_rate_rad_s,
        s->altitude_m, s->vertical_speed_mps, s->load_g
    };
    return all_finite(values, sizeof values / sizeof *values)
        && s->airspeed_mps >= 0.0 && s->density_kgm3 >= 0.0;
}

static bool valid_command(const struct zfc_command *c)
{
    return (c->mode == ZFC_MODE_DIRECT || c->mode == ZFC_MODE_NORMAL_FBW)
        && !(c->holds & ~(unsigned)(ZFC_ALT_HOLD | ZFC_HDG_HOLD | ZFC_SPEED_HOLD))
        && within(c->roll, -1, 1) && within(c->pitch, -1, 1)
        && within(c->yaw, -1, 1) && within(c->trim, -1, 1)
        && within(c->flaps, 0, 1) && within(c->spoilers, 0, 1)
        && within(c->throttle, 0, 1)
        && isfinite(c->target_altitude_m) && isfinite(c->target_heading_rad)
        && isfinite(c->target_speed_mps) && c->target_speed_mps >= 0;
}

static bool valid_surfaces(const struct zfc_surfaces *s)
{
    return within(s->aileron, -travel.aileron, travel.aileron)
        && within(s->elevator, -travel.elevator, travel.elevator)
        && within(s->rudder, -travel.rudder, travel.rudder)
        && within(s->pitch_trim, -travel.pitch_trim, travel.pitch_trim)
        && within(s->flaps, 0, travel.flaps)
        && within(s->spoilers, 0, travel.spoilers);
}

static double clamp(double value, double low, double high)
{
    return fmin(fmax(value, low), high);
}

static double wrap_pi(double angle)
{
    const double wrapped = remainder(angle, 2.0 * PI);
    return wrapped == -PI ? PI : wrapped;
}

static double slew(double current, double target, double speed, double dt)
{
    const double error = target - current;
    if (dt >= fabs(error) / speed)
        return target;
    return current + copysign(speed * dt, error);
}

/* Smooth, monotone transition from full outward authority to recovery. */
static double authority(double value, double start, double end)
{
    const double t = (clamp(value, start, end) - start) / (end - start);
    return 1.0 - 2.0 * t * t * (3.0 - 2.0 * t);
}

/* The upper bound takes precedence when bounds cross. */
static double protect(double demand, double lower, double upper)
{
    return fmin(fmax(demand, lower), upper);
}

static double pressure(const struct zfc_sample *s)
{
    const double speed = s->airspeed_mps;
    return (s->density_kgm3 * (0.5 * speed)) * speed;
}

static void heading_hold(const struct zfc_sample *s, const struct zfc_command *c,
                         double bank, struct zfc_guidance *g, struct zfc_command *demand)
{
    g->heading_error_rad = wrap_pi(wrap_pi(c->target_heading_rad) - wrap_pi(s->heading_rad));
    g->bank_target_rad = clamp(g->heading_error_rad, -30 * DEG, 30 * DEG);
    const double roll_rate = clamp(s->roll_rate_rad_s, -2, 2);
    demand->roll = clamp(2.5 * (g->bank_target_rad - bank) - 0.45 * roll_rate, -1, 1);
}

static void altitude_hold(const struct zfc_sample *s, const struct zfc_command *c,
                          struct zfc_guidance *g, struct zfc_command *demand)
{
    const double altitude_error = clamp(c->target_altitude_m - s->altitude_m, -300, 300);
    g->vertical_speed_target_mps = clamp(0.08 * altitude_error, -8, 8);
    const double speed = fmax(s->airspeed_mps, 15);
    const double path = atan2(g->vertical_speed_target_mps, speed);
    const double climb_error = clamp(g->vertical_speed_target_mps - s->vertical_speed_mps, -25, 25);
    const double alpha = clamp(s->alpha_rad, -15 * DEG, 15 * DEG);
    g->pitch_target_rad = clamp(alpha + path + 0.018 * climb_error, -15 * DEG, 15 * DEG);
    const double pitch = clamp(s->pitch_rad, -PI, PI);
    const double pitch_rate = clamp(s->pitch_rate_rad_s, -2, 2);
    demand->pitch = clamp(3.0 * (g->pitch_target_rad - pitch) - 0.55 * pitch_rate, -1, 1);
}

static void guidance(const struct zfc_sample *s, const struct zfc_command *c, double bank,
                     struct zfc_guidance *g, struct zfc_command *demand)
{
    if (c->holds & ZFC_HDG_HOLD)
        heading_hold(s, c, bank, g, demand);
    if (c->holds & ZFC_ALT_HOLD)
        altitude_hold(s, c, g, demand);
    if (c->holds & ZFC_SPEED_HOLD) {
        const double error = c->target_speed_mps - s->airspeed_mps;
        g->throttle = clamp(c->throttle + 0.035 * error, 0, 1);
    }
}

static double protect_roll(const struct zfc_sample *s, double bank, double roll,
                           struct zfc_output *out)
{
    const double predicted = bank + 0.30 * clamp(s->roll_rate_rad_s, -2, 2);
    const double left = authority(fmax(-bank, -predicted), 55 * DEG, 79 * DEG);
    const double right = authority(fmax(bank, predicted), 55 * DEG, 79 * DEG);
    out->bank_prot_active = fmin(left, right) < 1;
    return protect(roll, -left, right);
}

static double protect_pitch(const struct zfc_config *c, const struct zfc_sample *s,
                            double pitch, double trim, struct zfc_output *out)
{
    const double max_g = c->category == ZFC_AEROBATIC ? 7.5 : 2.5;
    const double min_g = c->category == ZFC_AEROBATIC ? -3.0 : -1.0;
    const double upper = authority(s->load_g, max_g - 0.5, max_g + 0.5);
    const double lower = authority(-s->load_g, -min_g - 0.5, -min_g + 0.5);
    const double alpha_start = c->alpha_max_rad - 4 * DEG;
    const double alpha_end = c->alpha_max_rad + 2 * DEG;
    const double alpha_upper = authority(s->alpha_rad, alpha_start, alpha_end);
    const double alpha_lower = authority(-s->alpha_rad, alpha_start, alpha_end);
    out->alpha_prot_active = fmin(alpha_upper, alpha_lower) < 1;
    out->load_prot_active = fmin(upper, lower) < 1;
    if (!out->alpha_prot_active && !out->load_prot_active)
        return pitch;

    /* Limit combined elevator and trim moment. Stall recovery takes
     * precedence over load protection in either direction. */
    const double max_pitch = travel.elevator * out->control_gain;
    const double pitch_range = max_pitch + fabs(trim);
    const double load_limited = protect(pitch + trim, -pitch_range * lower, pitch_range * upper);
    return protect(load_limited, -pitch_range * alpha_lower, pitch_range * alpha_upper) - trim;
}

static double coordinate_yaw(const struct zfc_sample *s, double bank, double roll, double yaw)
{
    const double turn_rate = 9.80665 * sin(bank) / fmax(s->airspeed_mps, 15);
    const double yaw_rate = clamp(s->yaw_rate_rad_s, -3, 3);
    const double beta = clamp(s->beta_rad, -1, 1);
    return clamp(yaw + 0.12 * roll + 0.8 * (turn_rate - yaw_rate) + 1.2 * beta, -1, 1);
}

static struct zfc_surfaces targets(const struct zfc_config *c, const struct zfc_sample *s,
                                   const struct zfc_command *command, struct zfc_output *out,
                                   double trim)
{
    struct zfc_command demand = *command;
    struct zfc_surfaces target = {
        .flaps = travel.flaps * command->flaps,
        .spoilers = travel.spoilers * command->spoilers,
        .pitch_trim = trim
    };
    out->guidance.throttle = command->throttle;
    if (command->mode == ZFC_MODE_NORMAL_FBW) {
        const double bank = wrap_pi(s->bank_rad);
        guidance(s, command, bank, &out->guidance, &demand);
        demand.roll = protect_roll(s, bank, demand.roll, out);
        demand.yaw = coordinate_yaw(s, bank, demand.roll, demand.yaw);
    }

    double pitch = out->control_gain * travel.elevator * demand.pitch;
    if (command->mode == ZFC_MODE_NORMAL_FBW)
        pitch = protect_pitch(c, s, pitch, trim, out);
    target.aileron = out->control_gain * travel.aileron * demand.roll;
    target.elevator = clamp(pitch, -travel.elevator, travel.elevator);
    target.rudder = out->control_gain * travel.rudder * demand.yaw;
    return target;
}

static struct zfc_surfaces actuate(struct zfc_surfaces current, struct zfc_surfaces target,
                                   double dt)
{
    return (struct zfc_surfaces){
        slew(current.aileron, target.aileron, rate.aileron, dt),
        slew(current.elevator, target.elevator, rate.elevator, dt),
        slew(current.rudder, target.rudder, rate.rudder, dt),
        slew(current.flaps, target.flaps, rate.flaps, dt),
        slew(current.spoilers, target.spoilers, rate.spoilers, dt),
        target.pitch_trim
    };
}

static bool aerodynamic_loads(const struct zfc_config *c, struct zfc_output *out)
{
    const struct zfc_surfaces *s = &out->surfaces;
    const double q_area = out->q_bar_pa * c->wing_area_m2;
    if (!isfinite(q_area))
        return false;

    const double flap = s->flaps / travel.flaps;
    const double spoiler = s->spoilers / travel.spoilers;
    out->roll_nm = q_area * (c->roll_coefficient * (s->aileron / travel.aileron)) * c->span_m;
    out->pitch_nm = q_area * (c->pitch_coefficient * ((s->elevator + s->pitch_trim)
                            / travel.elevator)) * c->chord_m;
    out->yaw_nm = q_area * (c->yaw_coefficient * (s->rudder / travel.rudder)) * c->span_m;
    out->flap_lift_n = q_area * (0.8 * flap);
    out->flap_drag_n = q_area * (0.12 * flap * flap);
    out->spoiler_lift_n = q_area * (-0.7 * spoiler);
    out->spoiler_drag_n = q_area * (0.18 * spoiler);
    const double loads[] = {out->roll_nm, out->pitch_nm, out->yaw_nm, out->flap_lift_n,
                            out->flap_drag_n, out->spoiler_lift_n, out->spoiler_drag_n};
    return all_finite(loads, sizeof loads / sizeof *loads);
}

enum zcontract_err zfc_step(const struct zfc_config *config, struct zfc_state *state,
                            const struct zfc_sample *sample, const struct zfc_command *command,
                            double dt_s, struct zfc_output *out)
{
    if (!config || !state || !sample || !command || !out)
        return ZCONTRACT_INVALID_ARG;
    if (!valid_config(config) || !valid_surfaces(&state->surfaces) || !valid_sample(sample)
        || !valid_command(command) || !isfinite(dt_s) || dt_s < 0)
        return ZCONTRACT_OUT_OF_RANGE;

    struct zfc_output next = {.q_bar_pa = pressure(sample), .control_gain = 1.0};
    if (!isfinite(next.q_bar_pa))
        return ZCONTRACT_OVERFLOW;
    if (next.q_bar_pa > config->reference_q_pa)
        next.control_gain = config->reference_q_pa / next.q_bar_pa;

    const double trim_target = travel.pitch_trim * command->trim * next.control_gain;
    const double trim = slew(state->surfaces.pitch_trim, trim_target, rate.pitch_trim, dt_s);
    const struct zfc_surfaces target = targets(config, sample, command, &next, trim);
    next.surfaces = actuate(state->surfaces, target, dt_s);
    if (!aerodynamic_loads(config, &next))
        return ZCONTRACT_OVERFLOW;

    state->surfaces = next.surfaces;
    *out = next;
    return ZCONTRACT_OK;
}
