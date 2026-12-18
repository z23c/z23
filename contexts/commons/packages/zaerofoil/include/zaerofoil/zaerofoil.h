/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZAEROFOIL_H
#define ZAEROFOIL_H

typedef struct { double x, y, z; } za_vec;
typedef struct { double w, x, y, z; } za_quat;
typedef struct { double temperature, pressure, density, sound; } za_air;
typedef struct { double cl, cd, cm; } za_coeff;
typedef struct { za_vec position, velocity, rates; za_quat attitude; } za_state;
typedef struct {
    double aileron, elevator, rudder, throttle;
    double thrust_max, torque_max;
} za_control;
typedef struct { za_vec force, moment; } za_load;
typedef struct { za_state state; za_control control; double alpha; } za_solution;

#define ZA_MASS 1000.0
#define ZA_G 9.80665
#define ZA_PI 3.14159265358979323846

bool za_atmosphere(double altitude, za_air *out);
bool za_pg(double mach, double *out);
bool za_polar(double alpha, double mach, double aspect, double efficiency, za_coeff *out);
/* Aerodynamic and propulsion loads about the mass center, excluding gravity. */
bool za_loads(const za_state *state, const za_control *control, za_load *out);
/* The input state may also receive the result. */
bool za_step(const za_state *state, const za_control *control, double dt, za_state *out);
bool za_trim(double speed, double altitude, za_solution *out);

#endif
