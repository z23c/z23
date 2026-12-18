/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zboatcontrol/zboatcontrol.h"

#include <math.h>

static const double pi = 3.14159265358979323846;

static bool bounded(double value, double low, double high)
{
    return isfinite(value) && value >= low && value <= high;
}

static bool nonnegative(const double *values, size_t count)
{
    for (size_t i = 0; i < count; ++i)
        if (!isfinite(values[i]) || values[i] < 0)
            return false;
    return true;
}

static bool config_valid(const zbc_config *c)
{
    const double nonnegative_fields[] = {
        c->rudder_area, c->rudder_aft, c->rudder_depth, c->prop_aft,
        c->prop_depth, c->prop_half_spacing, c->bow_max_force,
        c->bow_forward, c->bow_depth, c->heading_kp, c->heading_kd,
        c->speed_kp, c->speed_ki
    };
    return c->prop_type >= ZBC_SINGLE_SCREW && c->prop_type <= ZBC_AZIMUTH_POD &&
           zcontract_si_finite_mass(c->density) && zcontract_si_finite_mass(c->diameter) &&
           zcontract_si_finite_mass(c->max_prop_rps) &&
           zcontract_si_finite_mass(c->rudder_rate_rad_s) &&
           bounded(c->max_rudder_deg, 0, 90) &&
           nonnegative(nonnegative_fields, sizeof nonnegative_fields / sizeof *nonnegative_fields);
}

static bool input_valid(const zbc_input *in)
{
    const double depths[] = {in->shaft_submergence, in->starboard_shaft_submergence};
    return zcontract_si_finite_dt(in->dt) && isfinite(in->v_flow) &&
           isfinite(in->heading) && isfinite(in->yaw_rate) &&
           isfinite(in->target_heading) && isfinite(in->target_speed) &&
           zcontract_si_quat_unit(in->body_to_world) &&
           bounded(in->helm, -1, 1) && bounded(in->throttle, -1, 1) &&
           bounded(in->port_throttle, -1, 1) && bounded(in->starboard_throttle, -1, 1) &&
           bounded(in->bow, -1, 1) && bounded(in->submersion, 0, 1) &&
           bounded(in->starboard_submersion, 0, 1) &&
           nonnegative(depths, sizeof depths / sizeof *depths);
}

static double clamp(double value, double low, double high)
{
    /* Comparisons preserve NaN for the final arithmetic check. */
    if (value < low)
        return low;
    if (value > high)
        return high;
    return value;
}

static double heading_error(const zbc_input *in)
{
    const double turn = 2 * pi;
    const double error = remainder(remainder(in->target_heading, turn) -
                                   remainder(in->heading, turn), turn);
    return error == pi ? -pi : error;
}

static double cruise(const zbc_config *c, const zbc_input *in, zbc_state *next)
{
    if (!in->speed_hold) {
        next->speed_integral = 0;
        return in->throttle;
    }
    const double error = in->target_speed - in->v_flow;
    const double p = c->speed_kp * error;
    const double old_integral = next->speed_integral;
    const double integrated = old_integral + c->speed_ki * (error * in->dt);
    if (!isfinite(p) || !isfinite(integrated))
        return NAN;
    const double integral = clamp(integrated, -1, 1);
    /* Keep integration that unwinds saturation, and stop at the command limit. */
    if (integral > old_integral)
        next->speed_integral = clamp(1 - p, old_integral, integral);
    else
        next->speed_integral = clamp(-1 - p, integral, old_integral);
    return p + next->speed_integral;
}

static double wet_fraction(double immersion)
{
    return immersion * immersion * (3 - 2 * immersion);
}

static double thrust_efficiency(double throttle)
{
    return throttle < 0 ? 0.65 : 1.0;
}

static double cavitation_ratio(const zbc_config *c, double sub_depth, double n_d)
{
    const double sigma_crit = 0.35;
    const double tip_speed = pi * n_d;
    /* Divide the pressure terms by density before forming the ratio. */
    const double pressure_per_density = (101325 - 2339) / c->density + 9.80665 * sub_depth;
    const double sigma_c = pressure_per_density / (0.5 * tip_speed) / tip_speed;
    return sigma_c / sigma_crit;
}

static double cavitation_factor(double ratio)
{
    ratio = clamp(ratio, 0, 1);
    return ratio * (2 - ratio);
}

static zbc_prop_result propeller(const zbc_config *c, double throttle,
                                double advance, double wet, double sub_depth)
{
    const double n = fabs(throttle) * c->max_prop_rps;
    if (n == 0 || wet == 0)
        return (zbc_prop_result){0};

    const double direction = copysign(1, throttle);
    const double n_d = n * c->diameter;
    const double j = (direction * advance) / n_d;
    /* Bounded open-water curves. A following flow unloads the driven screw. */
    const double kt = clamp(0.25 - 0.20 * j, 0, 0.40);
    const double kq = clamp(0.035 - 0.020 * j, 0, 0.055);
    const double scale = (c->density * wet) * (n_d * n_d) *
                         (c->diameter * c->diameter);
    const double loaded_scale = scale * cavitation_factor(cavitation_ratio(c, sub_depth, n_d));
    return (zbc_prop_result){j, direction * thrust_efficiency(throttle) * kt * loaded_scale,
                            direction * kq * loaded_scale * c->diameter};
}

static struct zcontract_vec3d cross(struct zcontract_vec3d a, struct zcontract_vec3d b)
{
    return (struct zcontract_vec3d){a.y*b.z - a.z*b.y, a.z*b.x - a.x*b.z,
                                   a.x*b.y - a.y*b.x};
}

static struct zcontract_vec3d add(struct zcontract_vec3d a, struct zcontract_vec3d b)
{
    return (struct zcontract_vec3d){a.x + b.x, a.y + b.y, a.z + b.z};
}

static struct zcontract_vec3d scale_vec(struct zcontract_vec3d v, double scale)
{
    return (struct zcontract_vec3d){v.x * scale, v.y * scale, v.z * scale};
}

static struct zcontract_vec3d rotate(struct zcontract_quatd q, struct zcontract_vec3d v)
{
    const struct zcontract_vec3d axis = {q.x, q.y, q.z};
    const struct zcontract_vec3d t = scale_vec(cross(axis, v), 2);
    return add(add(v, scale_vec(t, q.w)), cross(axis, t));
}

static void apply(zbc_wrench *wrench, struct zcontract_vec3d arm, struct zcontract_vec3d force)
{
    wrench->force = add(wrench->force, force);
    wrench->torque = add(wrench->torque, cross(arm, force));
}

static void twin_commands(const zbc_input *in, double throttle, double *port, double *starboard)
{
    double split = (in->port_throttle - in->starboard_throttle) / 2;
    if (in->speed_hold)
        split = clamp(split, fabs(throttle) - 1, 1 - fabs(throttle));
    *port = in->speed_hold ? clamp(throttle + split, -1, 1) : in->port_throttle;
    *starboard = in->speed_hold ? clamp(throttle - split, -1, 1) : in->starboard_throttle;
}

static double pivot_throttle(const zbc_config *c, double command, double other,
                             double wet, double other_wet, double depth, double other_depth)
{
    if (command == 0 || other == 0 || (command < 0) == (other < 0))
        return command;
    const double authority = wet * thrust_efficiency(command);
    const double other_authority = other_wet * thrust_efficiency(other);
    const double matched_command = fmin(fabs(command), fabs(other));
    const double matched_n_d = (matched_command * c->max_prop_rps) * c->diameter;
    const double matched_factor = cavitation_factor(cavitation_ratio(c, depth, matched_n_d));
    const double matched = authority * matched_factor;
    const double other_matched = other_authority *
                                 cavitation_factor(cavitation_ratio(c, other_depth, matched_n_d));
    if (matched <= other_matched)
        return command;

    /* Keep the unmatched static thrust and trim only the opposing portion. */
    const double n_d = (fabs(command) * c->max_prop_rps) * c->diameter;
    const double ratio = cavitation_ratio(c, depth, n_d);
    const double portion = matched_command / fabs(command);
    const double current_load = cavitation_factor(ratio);
    const double unmatched_load = current_load == 1 ? (1 - portion) * (1 + portion) :
                                  current_load - matched_factor * portion * portion;
    const double target_load = clamp(unmatched_load + (other_matched / authority) *
                                     portion * portion, 0, current_load);
    /* Invert the static load curve in squared throttle relative to command. */
    const double speed_squared = target_load <= ratio ? target_load :
                                 ratio / (2 - target_load / ratio);
    return command * sqrt(clamp(speed_squared, 0, 1));
}

static void shaft(zbc_output *out, const zbc_config *c, unsigned i,
                  double lateral, double angle, double spin)
{
    const struct zcontract_vec3d axis = {sin(angle), 0, -cos(angle)};
    apply(&out->body, (struct zcontract_vec3d){lateral, -c->prop_depth, c->prop_aft},
          scale_vec(axis, out->prop[i].thrust));
    out->body.torque = add(out->body.torque, scale_vec(axis, -spin * out->prop[i].shaft_torque));
}

static void propulsion(const zbc_config *c, const zbc_input *in, double throttle,
                       double rudder, zbc_output *out)
{
    const double wet = wet_fraction(in->submersion);
    if (c->prop_type == ZBC_TWIN_SCREW) {
        double port, starboard;
        const double other_wet = wet_fraction(in->starboard_submersion);
        twin_commands(in, throttle, &port, &starboard);
        const double depth = in->shaft_submergence;
        const double other_depth = in->starboard_shaft_submergence;
        const double port_trimmed = pivot_throttle(c, port, starboard, wet, other_wet,
                                                  depth, other_depth);
        const double starboard_trimmed = pivot_throttle(c, starboard, port, other_wet, wet,
                                                       other_depth, depth);
        out->prop[0] = propeller(c, port_trimmed, in->v_flow, wet, depth);
        out->prop[1] = propeller(c, starboard_trimmed, in->v_flow, other_wet, other_depth);
        shaft(out, c, 0, -c->prop_half_spacing, 0, 1);
        shaft(out, c, 1, c->prop_half_spacing, 0, -1);
    } else {
        const double angle = c->prop_type == ZBC_AZIMUTH_POD ? -rudder : 0;
        out->prop[0] = propeller(c, throttle, in->v_flow * cos(angle), wet,
                                 in->shaft_submergence);
        shaft(out, c, 0, 0, angle, 1);
    }
}

static double wash_speed(const zbc_config *c, const zbc_output *out)
{
    const double disk = (pi / 4) * c->diameter * c->diameter;
    const double ahead = fmax(0, out->prop[0].thrust) + fmax(0, out->prop[1].thrust);
    if (ahead == 0)
        return 0;
    const double disks = c->prop_type == ZBC_TWIN_SCREW ? 2 : 1;
    return sqrt((ahead / c->density) / (2 * disks * disk));
}

static void steering(const zbc_config *c, const zbc_input *in, double rudder, zbc_output *out)
{
    if (c->prop_type != ZBC_AZIMUTH_POD && c->rudder_area > 0)
        out->v_wash = wash_speed(c, out);
    if (rudder != 0 && c->prop_type != ZBC_AZIMUTH_POD && c->rudder_area > 0) {
        const double flow = in->v_flow + out->v_wash;
        const double stall_ratio = rudder / (35 * pi / 180);
        const double lift = 1.1 * stall_ratio * exp(0.5 * (1 - stall_ratio * stall_ratio));
        const double lateral = -0.5 * c->density * c->rudder_area * flow * fabs(flow) * lift;
        apply(&out->body, (struct zcontract_vec3d){0, -c->rudder_depth, c->rudder_aft},
              (struct zcontract_vec3d){lateral, 0, 0});
    }
    apply(&out->body, (struct zcontract_vec3d){0, -c->bow_depth, -c->bow_forward},
          (struct zcontract_vec3d){in->bow * c->bow_max_force, 0, 0});
}

static bool vec_finite(struct zcontract_vec3d v)
{
    return isfinite(v.x) && isfinite(v.y) && isfinite(v.z);
}

static bool output_finite(const zbc_output *out)
{
    for (unsigned i = 0; i < 2; ++i) {
        const zbc_prop_result p = out->prop[i];
        if (!isfinite(p.advance_ratio) || !isfinite(p.thrust) || !isfinite(p.shaft_torque))
            return false;
    }
    return isfinite(out->v_wash) && vec_finite(out->body.force) && vec_finite(out->body.torque) &&
           vec_finite(out->world.force) && vec_finite(out->world.torque);
}

enum zcontract_err zbc_step(const zbc_config *c, const zbc_input *in, zbc_state *state,
                           zbc_output *out)
{
    if (!c || !in || !state || !out || !config_valid(c) || !input_valid(in) ||
        !bounded(state->rudder_rad, -pi / 2, pi / 2) ||
        !bounded(state->speed_integral, -1, 1))
        return ZCONTRACT_INVALID_ARG;

    zbc_state next = *state;
    zbc_output staged = {0};
    const double demand = cruise(c, in, &next);
    const double limit = c->max_rudder_deg * (pi / 180);
    const double travel = c->rudder_rate_rad_s * in->dt;
    staged.heading_error = heading_error(in);
    double helm = in->helm;
    if (in->heading_hold)
        helm = c->heading_kp * staged.heading_error - c->heading_kd * in->yaw_rate;
    if (!isfinite(demand) || !isfinite(helm) || !isfinite(travel))
        return ZCONTRACT_OVERFLOW;

    const double target = clamp(helm, -1, 1) * limit;
    next.rudder_rad += clamp(target - next.rudder_rad, -travel, travel);
    propulsion(c, in, clamp(demand, -1, 1), next.rudder_rad, &staged);
    steering(c, in, next.rudder_rad, &staged);
    staged.world.force = rotate(in->body_to_world, staged.body.force);
    staged.world.torque = rotate(in->body_to_world, staged.body.torque);
    if (!output_finite(&staged))
        return ZCONTRACT_OVERFLOW;

    *state = next;
    *out = staged;
    return ZCONTRACT_OK;
}
