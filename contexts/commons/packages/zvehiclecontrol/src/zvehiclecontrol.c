/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zvehiclecontrol/zvehiclecontrol.h"
#include "zcontract/zcontract.h"
#include <math.h>

#define ZVC_MAX_STEER 0.55
#define ZVC_STEER_RATE 2.5
#define ZVC_ABS_CUTOFF 2.0

struct zvc_limits {
    double abs_slip, tcs_slip, yaw;
};

struct zvc_config zvc_default(void)
{
    return (struct zvc_config){
        .wheelbase = 2.65, .track = 1.58,
        .abs_slip_threshold = ZC_PEAK_SLIP, .tcs_slip_threshold = ZC_PEAK_SLIP,
        .esc_deadband = 0.08, .understeer = 0.002,
        .layout = ZC_RWD, .mode = ZVC_FULL_ASSISTS,
    };
}

static bool positive(double value)
{
    return isfinite(value) && value > 0;
}

static bool config_valid(const struct zvc_config *c)
{
    return positive(c->wheelbase) && positive(c->track)
        && positive(c->abs_slip_threshold) && positive(c->tcs_slip_threshold)
        && positive(c->esc_deadband) && isfinite(c->understeer) && c->understeer >= 0
        && (unsigned)c->layout <= ZC_AWD && (unsigned)c->mode <= ZVC_OFF;
}

static bool pedal(double value)
{
    return value >= 0 && value <= 1;
}

static bool input_valid(const struct zvc_input *in, const struct zchassis_state *f)
{
    if (!(fabs(in->steer) <= 1 && pedal(in->throttle) && pedal(in->brake)
          && pedal(in->handbrake) && in->gear_req >= -1 && in->gear_req <= 6
          && isfinite(f->vx) && isfinite(f->vy) && isfinite(f->yaw_rate)))
        return false;
    for (unsigned i = 0; i < ZVC_WHEEL_COUNT; ++i)
        if (!isfinite(f->slip[i]))
            return false;
    return true;
}

static double limit(double value, double magnitude)
{
    return fmax(-magnitude, fmin(magnitude, value));
}

static double rack_target(const struct zvc_config *c, double steer,
                          const struct zchassis_state *f, double geometry_limit)
{
    const double deadzone = 0.04;
    double travel = fmax(0, fabs(steer) - deadzone) / (1 - deadzone);
    double shaped = copysign(travel * (0.55 + 0.45 * travel * travel), steer);
    double speed = fabs(f->vx);
    double max_steer = ZVC_MAX_STEER / (1 + (speed / 20) * (speed / 20));
    if (c->mode != ZVC_OFF && speed >= ZVC_ABS_CUTOFF) {
        double counter = -copysign(1, f->vx) * atan2(f->vy, speed);
        if (shaped * counter > 0)
            shaped += limit(0.5 * counter, 0.25 * fabs(shaped));
    }
    return limit(shaped, 1) * fmin(max_steer, geometry_limit);
}

static bool wheel_angles(const struct zvc_config *c, double length, double track,
                         struct zvc_output *out)
{
    if (out->rack_angle == 0)
        return true;
    struct zchassis_pair wheels;
    if (!zchassis_ackermann(c->wheelbase, c->track, out->rack_angle, &wheels)) {
        /* The chassis helper limits geometry to its vehicle envelope.
         * Evaluate wider aspect ratios in scaled units. */
        double tangent = tan(out->rack_angle);
        double offset = track * (0.5 * tangent) / length;
        if (!(fabs(offset) < 1))
            return false;
        wheels.left = atan(tangent / (1 - offset));
        wheels.right = atan(tangent / (1 + offset));
    }
    out->delta_fl = wheels.left;
    out->delta_fr = wheels.right;
    return true;
}

static double yaw_target(const struct zvc_config *c, double speed, double angle)
{
    /* Evaluate v / (1 + K v²) without forming v² at high speed. */
    double gain = speed;
    if (c->understeer > 0)
        gain = fabs(speed) > 1 ? 1 / (1 / speed + c->understeer * speed)
                               : speed / (1 + c->understeer * speed * speed);
    return (gain * tan(angle)) / c->wheelbase;
}

static bool driven(enum zchassis_layout layout, unsigned wheel)
{
    return wheel < ZVC_RL ? layout != ZC_RWD : layout != ZC_FWD;
}

static double fraction(double excess, double span)
{
    return excess / (span + excess);
}

static double travel_direction(double vx, int gear_req)
{
    return (vx < 0 || (vx == 0 && gear_req < 0)) ? -1 : 1;
}

static void traction(const struct zvc_config *c, const struct zchassis_state *f,
                     double slip_limit, struct zvc_output *out)
{
    double direction = travel_direction(f->vx, out->gear_req);
    double peak = 0;
    for (unsigned i = 0; i < ZVC_WHEEL_COUNT; ++i)
        if (driven(c->layout, i))
            peak = fmax(peak, direction * f->slip[i]);

    if (peak > slip_limit && out->throttle_out > 0) {
        out->tcs_active = true;
        out->throttle_out *= 1 - 0.85 * fraction(peak - slip_limit, 0.12);
    }
}

static void stability(const struct zchassis_state *f, struct zvc_limits limits,
                      struct zvc_output *out)
{
    double speed = fabs(f->vx);
    double error = f->yaw_rate - out->r_target;
    if (speed <= ZVC_ABS_CUTOFF || fabs(error) <= limits.yaw)
        return;

    /* Project yaw onto the direction of the requested turn. With a straight
     * rack, excess rotation defines the turn. Reverse swaps wheel sides. */
    double turn = out->r_target == 0 ? f->yaw_rate : out->r_target;
    bool left = (turn < 0) == (f->vx < 0);
    bool oversteer = (error < 0) == (turn < 0);
    unsigned wheel = oversteer ? (left ? ZVC_FR : ZVC_FL) : (left ? ZVC_RL : ZVC_RR);
    double severity = fraction(fmin(fabs(error) - limits.yaw, 10), 0.20);
    severity *= fraction(speed - ZVC_ABS_CUTOFF, 2);
    out->esc_active = true;
    out->brake_torque[wheel] += 900 * severity;
    out->throttle_out *= 1 - 0.3 * severity;
}

static void brakes(const struct zvc_input *in, const struct zchassis_state *f,
                   enum zvc_mode mode, double slip_limit, struct zvc_output *out)
{
    double direction = travel_direction(f->vx, out->gear_req);
    for (unsigned i = 0; i < ZVC_WHEEL_COUNT; ++i) {
        bool rear = i >= ZVC_RL;
        double torque = out->brake_torque[i] + in->brake * (rear ? 1800 : 3000);
        double excess = -direction * f->slip[i] - slip_limit;
        if (mode != ZVC_OFF && fabs(f->vx) >= ZVC_ABS_CUTOFF && torque > 0 && excess > 0) {
            torque *= 1 - 0.95 * fraction(excess, 0.08);
            out->abs_active = true;
        }
        if (rear)
            torque = fmax(torque, 1800 * in->handbrake);
        out->brake_torque[i] = torque;
    }
}

static bool steer(const struct zvc_config *c, double command, const struct zchassis_state *f,
                  double dt, double previous, struct zvc_output *next)
{
    double scale = fmax(c->wheelbase, c->track);
    double length = c->wheelbase / scale;
    double track = c->track / scale;
    double geometry_limit = 0.95 * atan2(length, 0.5 * track);
    double target = rack_target(c, command, f, geometry_limit);
    double max_change = ZVC_STEER_RATE * fmin(dt, 1);
    double change = target - previous;
    next->rack_angle = fabs(change) <= max_change ? target
                     : previous + copysign(max_change, change);
    if (fabs(next->rack_angle) > geometry_limit || !wheel_angles(c, length, track, next))
        return false;
    next->r_target = yaw_target(c, f->vx, next->rack_angle);
    return isfinite(next->r_target);
}

bool zvc_step(const struct zvc_config *c, const struct zvc_input *in,
              const struct zchassis_state *f, double dt,
              struct zvc_state *state, struct zvc_output *out)
{
    if (!c || !in || !f || !state || !out || !zcontract_si_finite_dt(dt)
        || !config_valid(c) || !input_valid(in, f) || !(fabs(state->rack_angle) <= ZVC_MAX_STEER))
        return false;

    struct zvc_output next = {.throttle_out = in->throttle, .gear_req = in->gear_req};
    if (!steer(c, in->steer, f, dt, state->rack_angle, &next))
        return false;

    double sport = c->mode == ZVC_SPORT ? 1 : 0;
    struct zvc_limits limits = {c->abs_slip_threshold + 0.015 * sport,
                               c->tcs_slip_threshold + 0.06 * sport,
                               c->esc_deadband + 0.08 * sport};
    if (c->mode != ZVC_OFF) {
        traction(c, f, limits.tcs_slip, &next);
        stability(f, limits, &next);
    }
    brakes(in, f, c->mode, limits.abs_slip, &next);
    state->rack_angle = next.rack_angle;
    *out = next;
    return true;
}
