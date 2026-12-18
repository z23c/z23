/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZDRIVETRAIN_H
#define ZDRIVETRAIN_H
#include <stdint.h>
#include <stddef.h>

enum zd_mode { ZD_OPEN, ZD_LOCKED, ZD_LSD };
enum { ZD_GEARS = 8 };

struct zd_config {
    double idle, peak, redline, torque, drag, capacity;
    double engine_i, shaft_i, wheel_i, efficiency, bias, optimal_slip;
    double reverse, forward[ZD_GEARS];
    size_t count;
    enum zd_mode mode;
};

struct zd_state {
    double rpm, left, right;
};

struct zd_input {
    int gear;
    double dt, throttle, engagement, brake, rolling_speed;
    double grip_l, grip_r, road_l, road_r;
};

struct zd_split {
    double left, right;
};

struct zd_result {
    struct zd_split drive, brakes;
    double engine, clutch, ratio, reflected;
    double work, loss, energy_change;
    double spool; /* Drive constraint torque (Nm), added left and subtracted right. */
};

struct zd_config zd_default(void);
bool zd_distribute(enum zd_mode mode, double bias, double requested,
                   double grip_l, double grip_r, struct zd_split *out);
bool zd_step(const struct zd_config *config, const struct zd_input *input,
             struct zd_state *state, struct zd_result *result);
bool zd_balanced(const struct zd_result *result, double tolerance_j);
uint64_t zd_digest(const struct zd_state *state);
#endif
