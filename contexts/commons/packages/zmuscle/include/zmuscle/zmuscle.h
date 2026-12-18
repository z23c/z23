/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZMUSCLE_H
#define ZMUSCLE_H

#include <stddef.h>

typedef struct {
    double optimal_length, max_force, max_speed, eccentric_limit;
    double resting_angle, radius_a, radius_b, moment_arm;
    double tau_act, tau_deact;
    double length, velocity, activation, excitation;
} zmuscle_fiber;

typedef struct {
    double activation, angle, muscle_force, tendon_force;
    double radius_a, radius_b, torque;
} zmuscle_result;

typedef struct {
    double angle, speed, inertia, external_torque;
} zmuscle_joint;

double zmuscle_active(double length_ratio);
double zmuscle_passive(double length_ratio);
double zmuscle_velocity(double speed_ratio, double eccentric_limit);
double zmuscle_activate(double activation, double excitation, double dt,
                        double tau_act, double tau_deact);

bool zmuscle_step(const zmuscle_fiber *fibers, size_t count, double dt,
                  zmuscle_result *results, size_t capacity, zmuscle_joint *joint);

#endif
