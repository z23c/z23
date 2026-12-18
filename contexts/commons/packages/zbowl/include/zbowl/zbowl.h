// SPDX-License-Identifier: Apache-2.0
#ifndef ZBOWL_H
#define ZBOWL_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
    double x, y, z;
} zb_vec;
typedef struct {
    double w;
    zb_vec v;
} zb_quat;
typedef struct {
    double a[3][3];
} zb_tensor;

// SI units. Cylinder center and unit axis are in the ball frame.
typedef struct {
    zb_vec center, axis;
    double radius, depth, density;
} zb_hole;

typedef struct {
    double radius, density;
    zb_vec axes, offset; // All zero axes omit the ellipsoid.
    double core_density;
    size_t count;
    zb_hole holes[3];
} zb_spec;

typedef struct {
    double mass, radius;
    zb_vec com;
    zb_tensor inertia, inverse;
    double principal[3], rg, differential, intermediate;
} zb_ball;

typedef struct {
    zb_vec position, velocity, omega; // World COM, world velocity, body spin
    zb_quat orientation;              // Body to world
    double flare, carried, absorbed;
    zb_vec pole;
    double rings[33]; // Oil by contact latitude about initial body spin
} zb_state;

enum { ZB_BOARDS = 39, ZB_ROWS = 61, ZB_PINS = 10 };
typedef enum { ZB_HOUSE_SHOT, ZB_FLAT_SPORT, ZB_SHORT_35FT, ZB_LONG_45FT } zb_pattern;
typedef struct {
    double film[ZB_ROWS][ZB_BOARDS];
} zb_lane;
typedef struct {
    double x, z, vx, vz;
} zb_pin;

bool zbowl_build(const zb_spec *spec, zb_ball *out);
bool zbowl_pattern(zb_lane *lane, zb_pattern pattern);
double zbowl_oil(const zb_lane *lane, double x, double z);
double zbowl_mu(double film);
double zbowl_energy(const zb_ball *ball, const zb_state *state);
double zbowl_momentum(const zb_ball *ball, const zb_state *state);
double zbowl_slip(const zb_ball *ball, const zb_state *state);
// Null lane selects free flight. Torque is body-fixed, force is world-fixed.
bool zbowl_step(const zb_ball *ball, zb_state *state, zb_lane *lane, zb_vec force, zb_vec torque,
                double dt);
bool zbowl_rack(zb_pin pins[ZB_PINS]);
bool zbowl_impact(const zb_ball *ball, zb_state *state, zb_pin pins[ZB_PINS], double restitution,
                  double dt);
uint64_t zbowl_digest(const zb_state *state);

#endif
