/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include <float.h>
#include "zpip_internal.h"

static bool finite_vec(const double v[3])
{
    const double limit = DBL_MAX / 1024.0;
    return fabs(v[0]) <= limit && fabs(v[1]) <= limit && fabs(v[2]) <= limit;
}

static bool phase_valid(double phase, double cycle)
{
    return phase >= 0.0 && phase < cycle;
}

bool zpip_body_valid(const struct zpip_body *body)
{
    return finite_vec(body->pos) && finite_vec(body->vel) && isfinite(body->yaw) &&
           fabs(body->pitch) <= ZPIP_PI / 2.0 && phase_valid(body->bob_phase, ZPIP_TAU) &&
           phase_valid(body->blink_timer, 1.0) && phase_valid(body->beacon_pulse, 1.0) &&
           (unsigned)body->mood <= ZPIP_MOOD_CONCERNED;
}

static void spring_step(struct zpip_body *body, const double shoulder[3], double step)
{
    const double omega = 6.0;
    body->bob_phase = fmod(body->bob_phase + ZPIP_TAU * 0.8 * step, ZPIP_TAU);
    double bob = 0.09 * sin(body->bob_phase);
    for (size_t axis = 0; axis < 3; ++axis) {
        double target = shoulder[axis] + (axis == 1 ? bob : 0.0);
        double acceleration = omega * omega * (target - body->pos[axis]) -
                              2.0 * omega * body->vel[axis];
        body->vel[axis] += step * acceleration;
        body->pos[axis] += step * body->vel[axis];
    }
}

static void turn_visor(struct zpip_body *body, const double player[3], double player_yaw,
                       double dt, bool alert)
{
    double yaw = player_yaw;
    double pitch = 0.0;
    double current_yaw = remainder(body->yaw, ZPIP_TAU);
    if (alert) {
        double x = player[0] - body->pos[0];
        double y = player[1] - body->pos[1];
        double z = player[2] - body->pos[2];
        double lateral = hypot(x, z);
        yaw = lateral > 0.0 ? atan2(-x, -z) : current_yaw;
        if (lateral > 0.0 || y != 0.0)
            pitch = atan2(y, lateral);
    }
    double blend = -expm1(-8.0 * dt);
    double turn = remainder(yaw - current_yaw, ZPIP_TAU);
    body->yaw = remainder(current_yaw + blend * turn, ZPIP_TAU);
    body->pitch += blend * (pitch - body->pitch);
    body->pitch = zpip_clamp(body->pitch, -ZPIP_PI / 2.0, ZPIP_PI / 2.0);
}

enum zcontract_err zpip_step_kinematics(struct zpip_body *body,
                                       const double player_pos[3], double player_yaw,
                                       double dt, bool alert_active)
{
    if (!ZPIP_REGIONS(ZPIP_OBJECT(body), {player_pos, 3 * sizeof *player_pos}) ||
        !zcontract_si_finite_dt(dt) || dt > 10.0 || !isfinite(player_yaw) ||
        !finite_vec(player_pos) || !zpip_body_valid(body))
        return ZCONTRACT_INVALID_ARG;

    double heading = remainder(player_yaw, ZPIP_TAU);
    double c = cos(heading);
    double s = sin(heading);
    const double shoulder[3] = {
        player_pos[0] + 0.85 * c + 0.45 * s,
        player_pos[1] + 1.55,
        player_pos[2] - 0.85 * s + 0.45 * c
    };
    /* Bound each semi-implicit step by 1/60 s for the entire frame interval. */
    unsigned steps = (unsigned)ceil(dt * 60.0);
    struct zpip_body next = *body;
    for (unsigned i = 0; i < steps; ++i) {
        spring_step(&next, shoulder, dt / steps);
        if (!finite_vec(next.pos) || !finite_vec(next.vel))
            return ZCONTRACT_OVERFLOW;
    }
    turn_visor(&next, player_pos, heading, dt, alert_active);
    next.blink_timer = fmod(next.blink_timer + dt * 0.31, 1.0);
    next.beacon_pulse = fmod(next.beacon_pulse + dt * (alert_active ? 2.5 : 0.85), 1.0);
    *body = next;
    return ZCONTRACT_OK;
}
