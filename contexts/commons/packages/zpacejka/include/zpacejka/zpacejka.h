/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZPACEJKA_H
#define ZPACEJKA_H
#include <stdbool.h>

/* SI units, radians. Wheel order is front left, front right, rear left, rear right. */
typedef struct {
    double b, c, d, e, sv, sh;
    double sensitivity;
} zp_curve;

typedef struct {
    zp_curve longitudinal, lateral;
    double reference_load, mu, lateral_scale, length_x, length_y;
} zp_tire;

typedef struct {
    double x, y;
} zp_pair;

typedef enum { ZP_WISHBONE, ZP_STRUT } zp_layout;
typedef struct {
    zp_layout layout;
    double spring, damper, bar, arm, pickup, inclination;
} zp_axle;

typedef struct {
    double mass, gravity, front, rear, track, height;
    double inertia[3];
    double radius, wheel_inertia, final_drive;
    zp_axle axle[2];
    zp_tire tire;
} zp_car;

typedef struct {
    double steer, engine_torque, gear, bias, brake;
} zp_input;

enum {
    ZP_X, ZP_Y, ZP_Z, ZP_VX, ZP_VY, ZP_VZ,
    ZP_ROLL, ZP_PITCH, ZP_YAW, ZP_P, ZP_Q, ZP_R,
    ZP_SPIN, ZP_KAPPA = ZP_SPIN + 4, ZP_ALPHA = ZP_KAPPA + 4,
    ZP_COUNT = ZP_ALPHA + 4
};
typedef struct {
    double v[ZP_COUNT];
} zp_state;

typedef struct {
    double normal[4], steer[4], torque[4];
    zp_pair force[4];
} zp_contact;

zp_car zp_default(void);
bool zp_force(const zp_tire *tire, double load, double kappa, double alpha, zp_pair *out);
bool zp_rate(const zp_car *car, const zp_input *input, const zp_state *state,
             zp_state *rate, zp_contact *contact);
bool zp_step(const zp_car *car, const zp_input *input, const zp_state *state,
             double dt, zp_state *out);
#endif
