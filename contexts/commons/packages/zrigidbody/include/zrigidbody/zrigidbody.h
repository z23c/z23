/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZRIGIDBODY_H
#define ZRIGIDBODY_H
#include <stddef.h>

typedef struct { double x, y, z; } zr_vec;
typedef struct { double w, x, y, z; } zr_quat;
typedef struct { double a[3][3]; } zr_tensor;
/* axes maps sorted principal coordinates into the input tensor frame. */
typedef struct { zr_vec moments; zr_quat axes; } zr_principal;
typedef enum { ZR_BOX, ZR_SPHERE, ZR_CYLINDER, ZR_CAPSULE, ZR_POINT } zr_shape;
typedef struct {
    /* Full box lengths, or x radius and z straight length along local z.
       rotation maps local axes into the assembly frame. */
    zr_shape shape;
    double mass;
    zr_vec center, size;
    zr_quat rotation;
} zr_child;
typedef struct { double mass; zr_vec center; zr_tensor inertia; } zr_compound;
/* orientation maps principal to world. Omega and torque use principal axes.
   Position, velocity, force and measured momentum use world axes. */
typedef struct { zr_vec position, velocity, omega; zr_quat orientation; } zr_state;
typedef struct { zr_vec momentum; double energy; } zr_diagnostics;

bool zr_diagonalize(zr_tensor tensor, zr_principal *out);
bool zr_assemble(const zr_child *parts, size_t count, size_t capacity, zr_compound *out);
bool zr_rotate(zr_quat q, zr_vec omega, double dt, zr_quat *out);
bool zr_implicit(zr_vec moments, zr_vec omega, zr_vec torque, double dt, zr_vec *out);
bool zr_step(zr_state *state, double mass, zr_vec moments, zr_vec force,
             zr_vec torque, double dt);
bool zr_coast(zr_state *state, zr_vec moments, double dt);
bool zr_measure(zr_quat q, zr_vec moments, zr_vec omega, zr_diagnostics *out);
#endif
