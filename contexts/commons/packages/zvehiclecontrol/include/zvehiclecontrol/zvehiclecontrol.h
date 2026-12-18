/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZVEHICLECONTROL_H
#define ZVEHICLECONTROL_H

#include "zchassis/zchassis.h"

enum zvc_mode { ZVC_FULL_ASSISTS, ZVC_SPORT, ZVC_OFF };
enum zvc_corner { ZVC_FL, ZVC_FR, ZVC_RL, ZVC_RR, ZVC_WHEEL_COUNT };

struct zvc_config {
    double wheelbase, track; /* metres */
    double abs_slip_threshold, tcs_slip_threshold; /* positive magnitudes */
    double esc_deadband; /* rad/s */
    double understeer; /* s²/m² */
    enum zchassis_layout layout;
    enum zvc_mode mode;
};

struct zvc_input {
    double steer; /* [-1, 1], positive left */
    double throttle, brake, handbrake; /* [0, 1] */
    int gear_req; /* -1 reverse, 0 neutral, 1..6 forward */
};

struct zvc_state {
    double rack_angle; /* radians, positive left */
};

struct zvc_output {
    double rack_angle, delta_fl, delta_fr; /* radians, positive left */
    double throttle_out, brake_torque[ZVC_WHEEL_COUNT]; /* fraction, N m */
    double r_target; /* rad/s, positive left */
    int gear_req;
    bool abs_active, tcs_active, esc_active;
};

struct zvc_config zvc_default(void);

/* Start with a zero-initialized state. Feedback uses signed longitudinal
 * velocity, leftward lateral velocity and yaw, and signed chassis slip.
 * Use disjoint caller-owned objects. Failure leaves state and out unchanged. */
bool zvc_step(const struct zvc_config *config, const struct zvc_input *input,
              const struct zchassis_state *feedback, double dt,
              struct zvc_state *state, struct zvc_output *out);

#endif
