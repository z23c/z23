/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZCOINPHYS_H
#define ZCOINPHYS_H

#define ZCOIN_LIMIT 256
#define ZCOIN_FIXTURES 16
#define ZCOIN_PAIRS 2048
#define ZCOIN_RADIUS 0.012
#define ZCOIN_HALF 0.0015

typedef struct {
    double x, y, z;
} zcoin_vec;

typedef struct {
    zcoin_vec center, axis, velocity, spin;
    double quiet;
} zcoin_body;

/* A zero extent vector denotes a plane through center with inward unit normal.
   Positive extents denote the half sizes of a translating box. */
typedef struct {
    zcoin_vec center, extent, normal, velocity, acceleration;
} zcoin_fixture;

typedef struct {
    zcoin_vec position, tangent;
    double depth, impulse, correction, mass;
} zcoin_point;

typedef struct {
    int a, b, count;
    zcoin_vec normal;
    zcoin_point point[4];
} zcoin_patch;

typedef struct {
    int count, fixtures;
    double mu_static, mu_kinetic;
    zcoin_body coin[ZCOIN_LIMIT];
    zcoin_fixture fixture[ZCOIN_FIXTURES];

    /* Solver storage. Negative b encodes fixture index -1-b. */
    int bank, pairs;
    double interval;
    zcoin_patch cache[3][ZCOIN_PAIRS];
    zcoin_vec drift[ZCOIN_LIMIT], turn[ZCOIN_LIMIT];
    int parent[ZCOIN_LIMIT];
    double idle[ZCOIN_LIMIT];
} zcoin_world;

bool zcoin_init(zcoin_world *world, double mu_static, double mu_kinetic);
bool zcoin_add(zcoin_world *world, const zcoin_body *body);
bool zcoin_attach(zcoin_world *world, const zcoin_fixture *fixture);
bool zcoin_step(zcoin_world *world, double seconds);

#endif
