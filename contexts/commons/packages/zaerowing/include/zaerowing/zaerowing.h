/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZAEROWING_H
#define ZAEROWING_H

#include <stddef.h>
#include <stdint.h>

#define ZAEROWING_MAX_STRIPS 4096

typedef struct { double x, y, z; } zaerowing_vec;
typedef struct {
    double aspect, efficiency, cd0, cm0, stall, transition;
} zaerowing_foil;

typedef struct {
    double cl, cd, cm, induced;
} zaerowing_polar;

/* Body axes forward, right, down. Angles in radians. */
typedef struct {
    zaerowing_vec arm;
    double area, chord, span, incidence, bank;
    double flap_gain, aileron_gain, elevator_gain;
    zaerowing_foil foil;
} zaerowing_strip;

typedef struct {
    zaerowing_vec velocity, omega;
    double altitude, height;
    double flap, aileron, elevator;
} zaerowing_state;

typedef struct {
    zaerowing_vec force, moment;
    uint64_t digest;
} zaerowing_loads;

/* delta_alpha0 is the signed change in zero-lift angle. */
bool zaerowing_section(const zaerowing_foil *foil, double alpha, double delta_alpha0,
                       double mach, double height_over_span, zaerowing_polar *out);

bool zaerowing_integrate(const zaerowing_state *state, const zaerowing_strip *strips,
                         size_t count, size_t capacity, zaerowing_loads *out);

#endif
