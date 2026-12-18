/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZBOWLDYN_H
#define ZBOWLDYN_H

#define ZB_ROWS 192
#define ZB_COLS 32
#define ZB_TRACK 32

typedef struct { double x, y, z; } zb_vec;
typedef struct { double w; zb_vec v; } zb_quat;
typedef struct {
    zb_vec center, axis;
    double radius, length, density;
} zb_hole;

typedef struct {
    double radius, inner, density;
    zb_vec axes, center;
    double core_mass;
    unsigned count;
    zb_hole holes[3];
} zb_shape;

typedef struct {
    double radius, mass, inertia[3][3], inverse[3][3];
    zb_vec com;
    double rg[3], differential, intermediate;
} zb_ball;

typedef enum { ZB_HOUSE, ZB_FLAT, ZB_REVERSE } zb_pattern;
typedef struct { double depth[ZB_ROWS][ZB_COLS]; } zb_lane;
typedef struct {
    zb_quat q;
    zb_vec position, velocity, momentum;
    zb_vec pap, contact;
    double flare, time;
    double oil[ZB_TRACK][ZB_TRACK];
} zb_state;

bool zb_build(const zb_shape *shape, zb_ball *ball);
bool zb_fill(zb_lane *lane, zb_pattern pattern, double depth);
double zb_mu(double depth, double slip, double grit);
zb_vec zb_ring(const zb_state *state, double phase);
double zb_energy(const zb_ball *ball, const zb_state *state);
bool zb_step(const zb_ball *ball, zb_state *state, zb_lane *lane,
             double grit, double dt);
#endif
