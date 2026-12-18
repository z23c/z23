/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZSUSPENSION_H
#define ZSUSPENSION_H

enum { ZS_X, ZS_Y, ZS_HEAVE, ZS_PITCH, ZS_ROLL, ZS_YAW,
       ZS_FL, ZS_FR, ZS_RL, ZS_RR, ZS_DOF };

typedef struct {
    double spring, ratio, bump, rebound;
    double stop_gap, stop_rate, droop, tire;
} zs_corner;

typedef struct {
    double sprung, unsprung, gravity;
    double a, b, track, height;
    double pitch_inertia, roll_inertia, yaw_inertia;
    double arb[2], anti_dive, anti_squat, ackermann_percent;
    zs_corner corner[4];
} zs_car;

typedef struct {
    double q[ZS_DOF], v[ZS_DOF];
} zs_state;

typedef struct {
    double ax, ay, yaw_moment, steer, road[4];
} zs_input;

typedef struct {
    double normal[4], travel[4], suspension[4], steer[2];
} zs_result;

zs_car zs_default(void);
bool zs_measure(const zs_car *car, const zs_state *state, const zs_input *input,
                zs_result *result);
bool zs_step(const zs_car *car, zs_state *state, const zs_input *input, double dt);

#endif
