/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZGRANULE_H
#define ZGRANULE_H

enum { ZG_GRAINS = 128, ZG_PLANES = 12, ZG_CONTACTS = 1024 };
typedef struct { double x, y, z; } zg_vec;
typedef struct {
    zg_vec position, velocity, spin;
    double radius, mass;
} zg_grain;
typedef struct { zg_vec normal; double offset; } zg_plane;
typedef struct {
    double young, shear, restitution, friction, kinetic, rolling;
} zg_material;
typedef struct { unsigned a, b; zg_vec displacement; bool sliding; } zg_contact;
typedef struct {
    zg_material material;
    zg_vec gravity;
    unsigned count, planes, contacts;
    zg_grain grain[ZG_GRAINS];
    zg_plane plane[ZG_PLANES];
    zg_contact history[ZG_CONTACTS];
} zg_world;

/* Effective modulus, effective radius and overlap. Invalid arguments yield NaN. */
double zg_hertz(double young, double radius, double overlap);

/* Distinct worlds. On failure discard the output. */
bool zg_step(const zg_world *input, zg_world *output, double dt);

#endif
