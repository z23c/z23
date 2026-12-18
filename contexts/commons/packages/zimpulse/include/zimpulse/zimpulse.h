/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZIMPULSE_H
#define ZIMPULSE_H
#include <stddef.h>

typedef struct { double x, y, z; } zi_vec;

typedef struct {
    zi_vec position, velocity, spin;
    double inv_mass;
    zi_vec inv_inertia; /* World diagonal */
    zi_vec push, turn; /* Pose correction rates */
} zi_body;

typedef enum { ZI_CONTACT, ZI_BALL, ZI_HINGE, ZI_SLIDER } zi_kind;

typedef struct {
    zi_vec linear, angular_a, angular_b;
    double target, diagonal, limit;
} zi_row;

typedef struct {
    size_t a, b;
    zi_kind kind;
    zi_vec arm_a, arm_b, axis, angular_error;
    double depth, friction, restitution, threshold;
    double erp, cfm, speed, effort;
    double lambda[6]; /* Persistent impulses in row order */
    double correction, tangent_weight;
    size_t count;
    zi_row rows[6];
} zi_constraint;

typedef struct {
    zi_body *bodies;
    size_t body_count, body_capacity;
    zi_constraint *constraints;
    size_t count, capacity;
    double dt;
    unsigned iterations;
    bool warm;
    double residual; /* Largest remaining projected impulse increment */
} zi_system;

bool zi_solve(zi_system *system);
#endif
