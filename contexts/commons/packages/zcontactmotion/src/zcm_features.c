/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
/* Post-collision displacement features: true contact speed, heading momentum,
 * banking lean and stride phase. */
#include "zcm_internal.h"

#include <string.h>

/* Turn the heading toward the input direction within the turn-rate limit.
 * Returns the heading change with the platform yaw removed. */
static double zcm_turn(struct zcm_state *s, const struct zchar_input *input,
                       double dt, double heading_before, double carry_yaw)
{
    double desired = s->heading;
    double limit = s->config.turn_rate * dt;
    if (hypot(input->move[0], input->move[1]) > 1e-9)
        desired = atan2(input->move[0], input->move[1]);
    s->heading = zcm_wrap(s->heading +
                          zcm_clamp(zcm_wrap(desired - s->heading), -limit, limit));
    return zcm_wrap(s->heading - heading_before - carry_yaw);
}

/* Critically damped springs smooth the animation speed, turn rate and lean so
 * the body never snaps between speeds. */
static bool zcm_springs(struct zcm_state *s, double dt)
{
    const struct zcm_contact *c = &s->contact;
    const struct zcm_config *cfg = &s->config;
    float dtf = (float)dt;
    float pitch, roll, limit = (float)ZCM_LEAN_LIMIT;
    if (!zpm_spring_step(&s->heading_rate, (float)(c->heading_delta / dt),
                         ZCM_TURN_OMEGA, dtf))
        return false;
    if (!zpm_spring_step(&s->speed, (float)c->ground_speed, ZCM_SPEED_OMEGA, dtf))
        return false;
    pitch = (float)(-s->speed.velocity * cfg->lean_gain);
    roll = (float)(-s->heading_rate.value *
                   zcm_clamp(c->ground_speed / cfg->max_speed, 0.0, 1.0) *
                   cfg->lean_gain);
    if (!zpm_spring_step(&s->lean_pitch, (float)zcm_clamp(pitch, -limit, limit),
                         ZCM_LEAN_OMEGA, dtf))
        return false;
    return zpm_spring_step(&s->lean_roll, (float)zcm_clamp(roll, -limit, limit),
                           ZCM_LEAN_OMEGA, dtf);
}

bool zcm_features(struct zcm_state *s, const double before[3],
                  double heading_before, const struct zcm_carry *carry,
                  const struct zchar_input *input, double dt)
{
    struct zcm_contact *c = &s->contact;
    for (int i = 0; i < 3; ++i) {
        c->displacement[i] = s->body.position[i] - before[i];
        c->carry[i] = carry->delta[i];
        c->contact_delta[i] = c->displacement[i] - c->carry[i];
    }
    c->velocity[0] = c->contact_delta[0] / dt;
    c->velocity[1] = c->contact_delta[2] / dt;
    c->ground_speed = hypot(c->velocity[0], c->velocity[1]);
    c->heading_delta = zcm_turn(s, input, dt, heading_before, carry->yaw);
    c->turn_in_place = fabs(c->heading_delta) > ZCM_EPS && c->ground_speed < ZCM_STOP_SPEED;
    return zcm_springs(s, dt);
}

double zcm_stride_length(double speed)
{
    double cadence = ZCM_CADENCE_BASE + ZCM_CADENCE_GAIN * speed;
    return speed > ZCM_STOP_SPEED ? speed / cadence : ZCM_MIN_STRIDE;
}

/* Bring a stopped gait onto the nearest double-support phase so both feet
 * finish their swing instead of freezing in the air. */
static void zcm_settle(struct zcm_state *s, double step)
{
    double to_zero = fmin(s->stride_phase, 1.0 - s->stride_phase);
    double to_half = fabs(s->stride_phase - 0.5);
    double target = to_zero <= to_half ? 0.0 : 0.5;
    double delta = target - s->stride_phase;
    if (delta > 0.5)
        delta -= 1.0;
    else if (delta < -0.5)
        delta += 1.0;
    s->stride_phase = fmod(s->stride_phase + zcm_clamp(delta, -step, step) + 1.0, 1.0);
}

/* Stride phase advances by distance actually travelled over the contact
 * surface, so a blocked body stops cycling. Turning in place adds cycles. */
void zcm_advance_phase(struct zcm_state *s, const struct zcm_contact *c, double dt)
{
    double distance, advance;
    if (!s->grounded)
        return;
    distance = hypot(c->contact_delta[0], c->contact_delta[2]);
    advance = distance / zcm_stride_length(c->ground_speed);
    if (c->turn_in_place)
        advance += fabs(c->heading_delta) * s->config.turn_stride;
    if (c->ground_speed < ZCM_STOP_SPEED && !c->turn_in_place) {
        zcm_settle(s, ZCM_SETTLE_RATE * dt);
        return;
    }
    s->stride_phase = fmod(s->stride_phase + advance, 1.0);
}
