/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZPROPELLER_H
#define ZPROPELLER_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
    double hub, radius, chord, pitch_length, inertia;
    unsigned blades;
    size_t count;
} zp_rotor;

typedef struct {
    double density, speed, alpha, rpm, collective;
    double pitch_rate, yaw_rate, sideslip;
} zp_flight;

typedef struct {
    double radius, loss, induced, axial_factor, swirl_factor;
    double thrust_per_m, torque_per_m;
} zp_station;

typedef struct {
    double thrust, torque, power, advance, ct, cp, efficiency;
    double pitch, yaw, gyro_pitch, gyro_yaw, collective;
} zp_result;

bool zp_solve(const zp_rotor *rotor, const zp_flight *flight,
              zp_station *stations, size_t capacity, zp_result *result);

bool zp_govern(const zp_rotor *rotor, const zp_flight *target,
               double shaft_torque, double low, double high,
               zp_station *stations, size_t capacity, zp_result *result);

uint64_t zp_digest(const zp_result *result);

#endif
